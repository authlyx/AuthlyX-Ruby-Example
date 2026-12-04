class AuthlyX
  module Internal
    class Transport
      def initialize(endpoint:, response_keys:, budget:, retry_limit:, clock:, ca_bundle:, on_state:)
        @endpoint = endpoint
        @response_keys = response_keys
        @budget = budget
        @retry_limit = retry_limit
        @clock = clock
        @http = Http.new(ca_bundle)
        @on_state = on_state
      end

      def send_request(path, body, authorize, retry_allowed)
        started = Clock.monotonic
        attempt = 0
        loop do
          remaining = @budget - (Clock.monotonic - started)
          raise timeout if remaining <= 0
          nonce = Crypto.random_hex(24)
          timestamp = @clock.now.to_s
          headers = { "Content-Type" => "application/json", "X-AuthlyX-Nonce" => nonce }
          headers.merge!(authorize.call(nonce, timestamp)) if authorize
          begin
            reply = @http.post(@endpoint + path, body, headers, remaining)
          rescue Http::Failure => failure
            @on_state.call("disconnected")
            raise timeout if failure.timed_out
            if retry_allowed && attempt < @retry_limit && Clock.monotonic - started + 0.2 < @budget
              sleep 0.15
              attempt += 1
              next
            end
            raise Error.new("NETWORK_ERROR", "Could not connect to AuthlyX.", "network")
          end
          result = read(reply, path, body, nonce)
          @on_state.call("online")
          if result["success"] && reply.status < 400
            return Result.new(true, result["code"], result["message"], result["data"], result["requestId"])
          end
          kind = reply.status == 429 || reply.status >= 500 ? "network" : "server"
          if retry_allowed && attempt < @retry_limit && (kind == "network" || result["code"] == "REQUEST_TIME_INVALID")
            delay = retry_delay(reply.headers["retry-after"].to_s, attempt)
            if delay >= 0 && delay < @budget - (Clock.monotonic - started) - 0.05
              sleep delay
              attempt += 1
              next
            end
          end
          raise Error.new(result["code"], result["message"], kind, status: reply.status, request_id: result["requestId"], data: result["data"])
        end
      end

      private

      def read(reply, path, body, nonce)
        raise Error.new("RESPONSE_INVALID", "The server response is too large.", "security") if reply.too_large
        outer = begin
          JsonCodec.decode(reply.body)
        rescue ArgumentError
          nil
        end
        unless outer.is_a?(Hash)
          raise Error.new("SERVICE_UNAVAILABLE", "The service is temporarily unavailable.", "network", status: reply.status) if reply.status >= 500
          raise Error.new("RESPONSE_INVALID", "The server response is not valid JSON.", "security", status: reply.status)
        end
        if !outer.key?("verification") && reply.status >= 500
          raise Error.new("SERVICE_UNAVAILABLE", "The service is temporarily unavailable.", "network", status: reply.status)
        end
        verified = verify(outer, reply.status, path, body, nonce)
        raise Error.new("RESPONSE_INVALID", "The server response could not be verified.", "security") unless verified
        verified
      end

      def verify(outer, status, path, body, nonce)
        proof = outer["verification"]
        return nil unless proof.is_a?(Hash) && proof["keyId"].is_a?(String) && proof["signedPayload"].is_a?(String) && proof["signature"].is_a?(String)
        pem = @response_keys[proof["keyId"]]
        return nil unless pem.is_a?(String) && proof["signedPayload"].bytesize <= 2_000_000
        key = Crypto.public_key_from_pem(pem)
        return nil unless Crypto.key_id(key) == proof["keyId"] && Crypto.verify(proof["signature"], proof["signedPayload"], key)
        signed = JsonCodec.decode(proof["signedPayload"])
        envelope = outer.reject { |name, _| name == "verification" }
        expected = { "method" => "POST", "path" => path, "nonce" => nonce, "bodySha256" => Crypto.sha256(body) }
        valid = signed.is_a?(Hash) &&
                signed["type"] == "authlyx.response.v3" &&
                signed["keyId"] == proof["keyId"] &&
                signed["httpStatus"] == status &&
                JsonCodec.equal?(signed["request"], expected) &&
                signed.key?("response") &&
                JsonCodec.equal?(signed["response"], envelope) &&
                envelope["message"].is_a?(String) &&
                [true, false].include?(envelope["success"]) &&
                envelope["code"].is_a?(String) &&
                envelope["requestId"].is_a?(String) &&
                signed["serverTime"].is_a?(String)
        return nil unless valid
        @clock.anchor(Clock.parse(signed["serverTime"]))
        signed["response"]
      rescue ArgumentError, TypeError, NoMethodError
        nil
      end

      def retry_delay(after, attempt)
        return 0.15 * (attempt + 1) if after.empty?
        return after.to_f if after.match?(/\A\d+\z/)
        Time.httpdate(after) - Time.now
      rescue ArgumentError
        @budget
      end

      def timeout
        Error.new("NETWORK_TIMEOUT", "The request timed out. Try again when connected.", "network")
      end
    end
  end
end
