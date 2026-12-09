# frozen_string_literal: true

# RookPhase Guard Telemetry Middleware for Ruby / Rails (Apache-2.0)
#
# Telemetry-only Rack middleware (fail-open, non-blocking, Ruby 3.0+ compatible).
# Aggregates parameterized route templates in memory and flushes a single compact
# heartbeat payload per flush interval using one fork-safe background worker thread,
# a reused persistent HTTPS connection, 429/5xx Retry-After backoff with re-merge,
# and an at_exit weak-reference flush hook.
#
# NOTE: This middleware does NOT block HTTP requests. Native in-app RASP blocking
# is available in the Go, Node.js, and Python SDKs.

require 'json'
require 'net/http'
require 'uri'
require 'weakref'

unless defined?(RookPhaseGuardMiddleware)
  class RookPhaseGuardMiddleware
    DEFAULT_ENDPOINT = 'https://app.rookphase.com/api/v1/guard/ingest'
    FLUSH_INTERVAL_S = 15.0
    MAX_ROUTES       = 100
    MAX_BACKOFF_S    = 60.0
    SDK_RUNTIME      = 'guard-ruby'

    @instances_mutex = Mutex.new
    @instances = []
    @at_exit_installed = false

    class << self
      def register_for_shutdown(instance)
        @instances_mutex.synchronize do
          @instances.reject! { |ref| !ref.weakref_alive? }
          @instances << WeakRef.new(instance)
          unless @at_exit_installed
            @at_exit_installed = true
            at_exit { shutdown_all }
          end
        end
      rescue StandardError
        nil
      end

      def shutdown_all
        refs = @instances_mutex.synchronize { @instances.dup }
        refs.each do |ref|
          next unless ref.weakref_alive?

          begin
            ref.__getobj__.shutdown(timeout: 1.5)
          rescue WeakRef::RefError, StandardError
            nil
          end
        end
      end
    end

    def initialize(app, service:, api_key: ENV.fetch('ROOKPHASE_GUARD_KEY', ''), endpoint: DEFAULT_ENDPOINT,
                   flush_interval: FLUSH_INTERVAL_S, max_routes: MAX_ROUTES, sender: nil)
      @app            = app
      @service        = service.to_s
      @api_key        = api_key.to_s
      @uri            = URI(endpoint)
      @flush_interval = [flush_interval.to_f, 0.05].max
      @max_routes     = [max_routes.to_i, 1].max
      @sender         = sender
      @mutex          = Mutex.new
      @cv             = ConditionVariable.new
      @route_counts   = Hash.new(0)
      @worker_pid     = nil
      @worker         = nil
      @stopped        = false
      @backoff_until  = 0.0
      self.class.register_for_shutdown(self)
    end

    def call(env)
      status, headers, body = @app.call(env)
      begin
        record_route(route_template(env))
      rescue StandardError
        # Strict fail-open invariant: telemetry errors (including ThreadError) never affect customer traffic.
        nil
      end
      [status, headers, body]
    end

    def shutdown(timeout: 2.0)
      worker = nil
      @mutex.synchronize do
        @stopped = true
        worker = @worker
        @cv.broadcast
      end
      worker&.join(timeout)
      remaining = drain_counts
      flush_counts(nil, remaining, requeue_on_failure: false) unless remaining.empty?
      nil
    rescue StandardError
      nil
    end

    private

    # Never transmit raw PATH_INFO or QUERY_STRING (may contain tokens or user IDs).
    # Supports Rails 7.1+ route_uri_pattern, Rails 5/6/7.0 path_parameters (controller#action),
    # Sinatra sinatra.route, and Rack SCRIPT_NAME. Unmatched requests map to _unmatched so
    # 404 scanner noise never inflates the root route.
    def route_template(env)
      method = env['REQUEST_METHOD'].to_s.upcase
      prefix = method.empty? ? '' : "#{method} "

      uri_pattern = env['action_dispatch.route_uri_pattern']
      if uri_pattern && !uri_pattern.to_s.empty?
        clean = uri_pattern.to_s.split('(').first.to_s
        return "#{prefix}#{clean}"
      end

      path_params = env['action_dispatch.request.path_parameters']
      if path_params.is_a?(Hash)
        ctrl = path_params[:controller] || path_params['controller']
        act  = path_params[:action] || path_params['action']
        if ctrl && act && !ctrl.to_s.empty? && !act.to_s.empty?
          return "#{prefix}rails:#{ctrl}##{act}"
        end
      end

      sinatra_route = env['sinatra.route']
      if sinatra_route && !sinatra_route.to_s.empty?
        return sinatra_route.to_s
      end

      script = env['SCRIPT_NAME'].to_s
      return "#{prefix}#{script}" unless script.empty?

      "#{prefix}_unmatched"
    end

    def record_route(route)
      return if @api_key.empty?

      @mutex.synchronize do
        return if @stopped

        merge_route_locked(route, 1)
        ensure_worker_locked!
      end
    end

    def merge_route_locked(route, count)
      if @route_counts.key?(route)
        @route_counts[route] += count
      elsif @route_counts.size < @max_routes
        @route_counts[route] = count
      else
        @route_counts['_other'] += count
      end
    end

    def requeue_counts(counts)
      return if counts.nil? || counts.empty?

      @mutex.synchronize do
        counts.each { |route, cnt| merge_route_locked(route, cnt) }
      end
    end

    def ensure_worker_locked!
      return if @worker_pid == Process.pid && @worker&.alive?

      # Reset state cleanly after Puma / Unicorn worker fork.
      @route_counts = Hash.new(0) if @worker_pid && @worker_pid != Process.pid
      @worker_pid = Process.pid
      @worker = Thread.new { run_worker }
      @worker.name = 'rookphase-guard-telemetry' if @worker.respond_to?(:name=)
    end

    def drain_counts
      @mutex.synchronize do
        return {} if @route_counts.empty?

        snapshot = @route_counts
        @route_counts = Hash.new(0)
        snapshot
      end
    end

    def run_worker
      http = nil
      next_flush = monotonic_now + @flush_interval

      loop do
        counts = nil
        should_exit = false

        @mutex.synchronize do
          until @stopped || monotonic_now >= [next_flush, @backoff_until].max
            target = [next_flush, @backoff_until].max
            remaining = target - monotonic_now
            break if remaining <= 0

            # ConditionVariable#wait(mutex, timeout) is portable across Ruby 2.7 - 4.0+.
            @cv.wait(@mutex, remaining)
          end

          if !@route_counts.empty? && (@stopped || monotonic_now >= @backoff_until)
            counts = @route_counts
            @route_counts = Hash.new(0)
          end
          next_flush = monotonic_now + @flush_interval
          should_exit = @stopped && @route_counts.empty?
        end

        http = flush_counts(http, counts, requeue_on_failure: !@stopped) if counts && !counts.empty?
        break if should_exit
      end
    ensure
      begin
        http&.finish if http&.started?
      rescue StandardError
        nil
      end
    end

    def flush_counts(http, counts, requeue_on_failure: true)
      total = counts.values.inject(0, :+)
      payload = {
        events: [
          {
            service: @service,
            category: 'heartbeat',
            sdk_runtime: SDK_RUNTIME,
            mode: 'telemetry',
            symbol_or_route: counts.keys.first.to_s,
            routes: counts,
            total_requests: total,
            symbol_executions: total,
            sink_taint_hits: 0
          }
        ]
      }

      if @sender
        resp = @sender.call(payload)
        if resp.is_a?(Hash) && (resp[:status].to_i == 429 || resp[:status].to_i >= 500)
          apply_backoff(resp[:retry_after])
          requeue_counts(counts) if requeue_on_failure
        end
        return http
      end

      http = open_http(http)
      req = Net::HTTP::Post.new(@uri.request_uri, {
        'Content-Type' => 'application/json',
        'X-RookPhase-Guard-Key' => @api_key
      })
      req.body = JSON.generate(payload)
      res = http.request(req)
      code = res.code.to_i
      if code == 429 || code >= 500
        apply_backoff(res['Retry-After'])
        requeue_counts(counts) if requeue_on_failure
      end
      http
    rescue StandardError
      begin
        http&.finish if http&.started?
      rescue StandardError
        nil
      end
      requeue_counts(counts) if requeue_on_failure
      nil # Fail-open: reconnect cleanly on next flush
    end

    def apply_backoff(raw_retry_after)
      secs = raw_retry_after.to_f
      secs = @flush_interval if secs <= 0
      secs = [secs, MAX_BACKOFF_S].min
      @mutex.synchronize do
        @backoff_until = monotonic_now + secs
      end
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
end
