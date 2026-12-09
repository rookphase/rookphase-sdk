# frozen_string_literal: true

# RookPhase Guard Telemetry Middleware for Ruby / Rails (Apache-2.0)
#
# Telemetry-only Rack middleware (fail-open, non-blocking).
# Reports parameterized route execution & service heartbeats to RookPhase Guard
# using a bounded SizedQueue (256), a single fork-safe background worker thread,
# and a reused persistent HTTPS connection.
#
# NOTE: This middleware does NOT block HTTP requests. Native in-app RASP blocking
# is available in the Go, Node.js, Python, Java, and Rust SDKs.

require 'json'
require 'net/http'
require 'uri'

class RookPhaseGuardMiddleware
  DEFAULT_ENDPOINT = 'https://app.rookphase.com/api/v1/guard/ingest'
  MAX_QUEUE_SIZE   = 256
  BATCH_SIZE       = 50
  FLUSH_INTERVAL_S = 5.0

  def initialize(app, service:, api_key: ENV.fetch('ROOKPHASE_GUARD_KEY', ''), endpoint: DEFAULT_ENDPOINT,
                 flush_interval: FLUSH_INTERVAL_S, batch_size: BATCH_SIZE, queue_size: MAX_QUEUE_SIZE)
    @app            = app
    @service        = service.to_s
    @api_key        = api_key.to_s
    @uri            = URI(endpoint)
    @flush_interval = flush_interval.to_f
    @batch_size     = batch_size.to_i
    @queue_size     = queue_size.to_i
    @mutex          = Mutex.new
    @queue          = SizedQueue.new(@queue_size)
    @worker_pid     = nil
    @worker         = nil
    @stopped        = false
  end

  def call(env)
    status, headers, body = @app.call(env)
    enqueue_event(route_template(env))
    [status, headers, body]
  end

  def shutdown(timeout: 2.0)
    @stopped = true
    @queue.close
    @worker&.join(timeout)
  end

  private

  # Never transmit raw PATH_INFO or query strings (may contain tokens or IDs).
  # Prefer framework route templates; fall back to mount prefix or '/'.
  def route_template(env)
    tpl = env['action_dispatch.route_uri_pattern'] || env['sinatra.route']
    if tpl && !tpl.empty?
      return tpl.to_s.split('(').first.to_s
    end
    script = env['SCRIPT_NAME'].to_s
    script.empty? ? '/' : script
  end

  def enqueue_event(route)
    return if @api_key.empty? || @stopped

    ensure_worker!
    @queue.push({
      service: @service,
      category: 'heartbeat',
      symbol_or_route: route,
      symbol_executions: 1,
      sink_taint_hits: 0,
      blocked: false
    }, true)
  rescue ThreadError, ClosedQueueError
    # Bounded queue full or shutting down — drop silently (fail-open).
    nil
  end

  def ensure_worker!
    return if @worker_pid == Process.pid && @worker&.alive?

    @mutex.synchronize do
      return if @worker_pid == Process.pid && @worker&.alive?

      # Reset queue cleanly after Puma / Unicorn worker fork.
      @queue = SizedQueue.new(@queue_size) if @worker_pid && @worker_pid != Process.pid
      @worker_pid = Process.pid
      @worker = Thread.new { run_worker }
      @worker.name = 'rookphase-guard-telemetry' if @worker.respond_to?(:name=)
    end
  end

  def run_worker
    http = nil
    batch = []
    next_flush = monotonic_now + @flush_interval

    loop do
      remaining = next_flush - monotonic_now
      if remaining > 0 && batch.size < @batch_size
        begin
          item = @queue.pop(timeout: remaining)
          if item.nil?
            break if @queue.closed?
          else
            batch << item
          end
        rescue ClosedQueueError
          break
        end
      end

      while batch.size < @batch_size && !@queue.empty?
        begin
          batch << @queue.pop(true)
        rescue ThreadError, ClosedQueueError
          break
        end
      end

      if !batch.empty? && (batch.size >= @batch_size || monotonic_now >= next_flush || @queue.closed?)
        http = flush_batch(http, batch)
        batch = []
        next_flush = monotonic_now + @flush_interval
      elsif batch.empty? && monotonic_now >= next_flush
        next_flush = monotonic_now + @flush_interval
      end

      break if @stopped && @queue.empty? && batch.empty?
    end
  ensure
    begin
      http&.finish if http&.started?
    rescue StandardError
      nil
    end
  end

  def flush_batch(http, events)
    http = open_http(http)
    req = Net::HTTP::Post.new(@uri.request_uri, {
      'Content-Type' => 'application/json',
      'X-RookPhase-Guard-Key' => @api_key
    })
    req.body = JSON.generate({ events: events })
    http.request(req)
    http
  rescue StandardError
    begin
      http&.finish if http&.started?
    rescue StandardError
      nil
    end
    nil # Fail-open: reconnect cleanly on next flush
  end

  def open_http(existing)
    return existing if existing&.started?

    http = Net::HTTP.new(@uri.host, @uri.port)
    http.use_ssl = (@uri.scheme == 'https')
    http.open_timeout = 1
    http.read_timeout = 1
    http.keep_alive_timeout = 30
    http.start
    http
  end

  def monotonic_now
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
