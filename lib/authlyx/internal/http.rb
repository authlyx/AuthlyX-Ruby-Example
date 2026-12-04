class AuthlyX
  module Internal
    class Http
      LIMIT = 2_000_000

      Reply = Struct.new(:status, :body, :headers, :too_large)

      class Failure < StandardError
        attr_reader :timed_out

        def initialize(timed_out)
          super(timed_out ? "Request timed out." : "Connection failed.")
          @timed_out = timed_out
        end
      end

      TIMEOUTS = [Net::OpenTimeout, Net::ReadTimeout, Timeout::Error].freeze
      FAILURES = [IOError, SystemCallError, SocketError, OpenSSL::SSL::SSLError, Net::HTTPBadResponse, EOFError].freeze

      def initialize(ca_bundle = nil)
        raise ArgumentError, "The CA bundle file does not exist." if ca_bundle && !File.file?(ca_bundle)
        @ca_bundle = ca_bundle
      end

      def post(url, body, headers, timeout)
        timeout = [timeout, 0.05].max
        deadline = Clock.monotonic + timeout
        uri = URI.parse(url)
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == "https"
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.ca_file = @ca_bundle if @ca_bundle
        http.open_timeout = timeout
        http.read_timeout = timeout
        http.write_timeout = timeout if http.respond_to?(:write_timeout=)
        http.ssl_timeout = timeout if http.use_ssl?
        http.keep_alive_timeout = 0
        request = Net::HTTP::Post.new(uri.request_uri)
        headers.each { |name, value| request[name] = value }
        request.body = body
        http.start do |connection|
          connection.request(request) { |response| return read(response, deadline) }
        end
      rescue *TIMEOUTS
        raise Failure.new(true)
      rescue *FAILURES
        raise Failure.new(Clock.monotonic >= deadline - 0.05)
      end

      private

      def read(response, deadline)
        received = +""
        too_large = false
        response.read_body do |chunk|
          raise Failure.new(true) if Clock.monotonic > deadline
          received << chunk
          if received.bytesize > LIMIT
            too_large = true
            break
          end
        end
        headers = {}
        response.each_header { |name, value| headers[name.downcase] = value }
        Reply.new(response.code.to_i, received.force_encoding(Encoding::UTF_8), headers, too_large)
      end
    end
  end
end
