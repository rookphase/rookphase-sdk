# frozen_string_literal: true

require 'json'
require 'minitest/autorun'
require 'socket'
require_relative './rookphase_guard'

class RookPhaseGuardMiddlewareTest < Minitest::Test
  def test_aggregates_routes_supports_rails_versions_and_flushes_on_shutdown
    batches = []
    mutex = Mutex.new
    inner = ->(_env) { [200, { 'Content-Type' => 'text/plain' }, ['ok']] }

    mw = RookPhaseGuardMiddleware.new(
      inner,
      service: 'narmypayroll',
      api_key: 'rk_guard_test_key',
      flush_interval: 60.0, # Long interval proves shutdown flushes without waiting or dropping!
      max_routes: 3,
      sender: ->(payload) { mutex.synchronize { batches << payload } }
    )

    # Rails 7.1+ route_uri_pattern (never leaks raw PATH_INFO token)
    25.times do
      mw.call({
        'REQUEST_METHOD' => 'POST',
        'PATH_INFO' => '/password_reset/secret-token-99999',
        'action_dispatch.route_uri_pattern' => '/password_reset/:token(.:format)'
      })
    end

    # Rails 5/6/7.0 path_parameters fallback (never reports bare '/' or raw PATH_INFO)
    15.times do
      mw.call({
        'REQUEST_METHOD' => 'GET',
        'PATH_INFO' => '/users/42/invoices/secret-id',
        'action_dispatch.request.path_parameters' => { controller: 'invoices', action: 'show', id: '42' }
      })
    end

    # Sinatra route
    mw.call({
      'REQUEST_METHOD' => 'GET',
      'PATH_INFO' => '/health/internal-secret',
      'sinatra.route' => 'GET /health'
    })

    # 4th distinct route rolls up into _other due to max_routes: 3
    mw.call({
      'REQUEST_METHOD' => 'GET',
      'PATH_INFO' => '/extra/secret-4',
      'SCRIPT_NAME' => '/admin'
    })

    mw.shutdown(timeout: 2.0)

    assert_equal 1, batches.size, 'Expected 42 HTTP requests to aggregate into 1 single heartbeat flush'
    events = batches.first[:events]
    assert_equal 1, events.size
    ev = events.first
    assert_equal 'heartbeat', ev[:category]
    assert_equal 'guard-ruby', ev[:sdk_runtime]
    assert_equal 'telemetry', ev[:mode]
    assert_equal 42, ev[:total_requests]
    assert_equal 25, ev[:routes]['POST /password_reset/:token']
    assert_equal 15, ev[:routes]['GET rails:invoices#show']
    assert_equal 1, ev[:routes]['GET /health']
    assert_equal 1, ev[:routes]['_other']

    serialized = JSON.generate(batches)
    refute_includes serialized, 'secret-token-99999'
    refute_includes serialized, 'secret-id'
    refute_includes serialized, 'internal-secret'
    refute_includes serialized, 'secret-4'
  end

  def test_double_loading_emits_no_constant_redefinition_warnings
    warnings = []
    old_verbose = $VERBOSE
    orig_warn = Warning.method(:warn)
    $VERBOSE = nil
    Warning.define_singleton_method(:warn) { |msg, **| warnings << msg }
    begin
      $VERBOSE = true
      load File.expand_path('./rookphase_guard.rb', __dir__)
    ensure
      $VERBOSE = nil
      Warning.define_singleton_method(:warn, orig_warn)
      $VERBOSE = old_verbose
    end
    assert_empty warnings, "Expected zero constant warnings on double-load, got: #{warnings.inspect}"
  end

  def test_http_transport_when_loopback_sockets_permitted
    begin
      server = TCPServer.new('127.0.0.1', 0)
    rescue Errno::EPERM, Errno::EACCES => e
      skip "Loopback TCP sockets blocked in sandbox: #{e.message}"
    end
    port = server.addr[1]
    received = []

    srv_thread = Thread.new do
      conn = server.accept
      req_line = conn.gets
      headers = {}
      while (line = conn.gets) && line != "\r\n"
        k, v = line.split(':', 2)
        headers[k.downcase.strip] = v.strip if k && v
      end
      body = conn.read(headers['content-length'].to_i)
      received << { req_line: req_line, key: headers['x-rookphase-guard-key'], body: JSON.parse(body) }
      conn.write("HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
      conn.close
    rescue StandardError
      nil
    end

    inner = ->(_env) { [200, { 'Content-Type' => 'text/plain' }, ['ok']] }
    mw = RookPhaseGuardMiddleware.new(
      inner,
      service: 'narmypayroll',
      api_key: 'rk_guard_test_key',
      endpoint: "http://127.0.0.1:#{port}/api/v1/guard/ingest",
      flush_interval: 0.05
    )

    mw.call({ 'REQUEST_METHOD' => 'GET', 'action_dispatch.route_uri_pattern' => '/orders/:id(.:format)' })
    mw.call({ 'REQUEST_METHOD' => 'GET', 'action_dispatch.route_uri_pattern' => '/orders/:id(.:format)' })
    mw.shutdown(timeout: 2.0)
    srv_thread.join(2.0)
    server.close

    refute_empty received
    assert_equal 'rk_guard_test_key', received.first[:key]
    events = received.first[:body]['events']
    assert_equal 1, events.size
    assert_equal 2, events.first['total_requests']
    assert_equal({ 'GET /orders/:id' => 2 }, events.first['routes'])
  end

  def test_fail_open_when_endpoint_unreachable
    inner = ->(_env) { [200, {}, ['alive']] }
    mw = RookPhaseGuardMiddleware.new(
      inner,
      service: 'narmypayroll',
      api_key: 'rk_guard_test_key',
      endpoint: 'http://127.0.0.1:1/unreachable',
      flush_interval: 10.0
    )

    5.times do
      status, _h, body = mw.call({ 'REQUEST_METHOD' => 'GET', 'PATH_INFO' => '/health' })
      assert_equal 200, status
      assert_equal ['alive'], body
    end
    mw.shutdown(timeout: 1.0)
  end
end
