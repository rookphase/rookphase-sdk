# frozen_string_literal: true

require 'json'
require 'minitest/autorun'
require 'socket'
require_relative './rookphase_guard'

class RookPhaseGuardMiddlewareTest < Minitest::Test
  def test_sends_route_template_never_raw_path_info_and_reuses_worker
    received = []
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]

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
      conn.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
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
      flush_interval: 0.1,
      batch_size: 2,
      queue_size: 4
    )

    mw.call({
      'PATH_INFO' => '/password_reset/secret-token-99999',
      'action_dispatch.route_uri_pattern' => '/password_reset/:token(.:format)'
    })
    mw.call({
      'PATH_INFO' => '/users/42/invoices/secret-id',
      'SCRIPT_NAME' => '/api'
    })
    mw.shutdown(timeout: 2.0)
    srv_thread.join(2.0)
    server.close

    refute_empty received
    assert_equal 'rk_guard_test_key', received.first[:key]
    events = received.first[:body]['events']
    assert_equal 2, events.size
    assert_equal '/password_reset/:token', events[0]['symbol_or_route']
    assert_equal '/api', events[1]['symbol_or_route']
    refute_includes JSON.generate(events), 'secret-token-99999'
    refute_includes JSON.generate(events), 'secret-id'
  end

  def test_fail_open_when_endpoint_unreachable_and_queue_full
    inner = ->(_env) { [200, {}, ['alive']] }
    mw = RookPhaseGuardMiddleware.new(
      inner,
      service: 'narmypayroll',
      api_key: 'rk_guard_test_key',
      endpoint: 'http://127.0.0.1:1/unreachable',
      flush_interval: 10.0,
      batch_size: 50,
      queue_size: 2
    )

    10.times do
      status, _h, body = mw.call({ 'PATH_INFO' => '/health' })
      assert_equal 200, status
      assert_equal ['alive'], body
    end
    mw.shutdown(timeout: 1.0)
  end
end
