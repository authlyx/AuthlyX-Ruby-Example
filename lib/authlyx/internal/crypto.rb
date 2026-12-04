class AuthlyX
  module Internal
    module Crypto
      SPKI_PREFIX = ["302a300506032b6570032100"].pack("H*").freeze
      PKCS8_PREFIX = ["302e020100300506032b657004220420"].pack("H*").freeze
      PEM = /-----BEGIN PUBLIC KEY-----([A-Za-z0-9+\/=\s]+)-----END PUBLIC KEY-----/.freeze

      module_function

      def native?
        return @native if defined?(@native)
        @native = begin
          seed = "\x01".b * 32
          key = OpenSSL::PKey.read(PKCS8_PREFIX + seed)
          signature = key.sign(nil, "authlyx")
          public_key = OpenSSL::PKey.read(key.public_to_der)
          public_key.verify(nil, signature, "authlyx") == true
        rescue StandardError, NotImplementedError
          false
        end
      end

      def sha256(value)
        OpenSSL::Digest::SHA256.hexdigest(value)
      end

      def random_hex(bytes)
        SecureRandom.hex(bytes)
      end

      def random_bytes(bytes)
        SecureRandom.random_bytes(bytes)
      end

      def base64(value)
        [value].pack("m0")
      end

      def unbase64(value)
        raise ArgumentError, "Invalid base64." unless value.is_a?(String)
        value.unpack1("m0")
      end

      def public_key(seed)
        return OpenSSL::PKey.read(PKCS8_PREFIX + seed).public_to_der.byteslice(12, 32) if native?
        Ed25519.public_key(seed)
      end

      def sign(message, seed)
        message = message.b
        signature = native? ? OpenSSL::PKey.read(PKCS8_PREFIX + seed).sign(nil, message) : Ed25519.sign(message, seed)
        base64(signature)
      end

      def verify(signature, message, public_key)
        raw = unbase64(signature)
        return false unless raw.bytesize == 64
        message = message.b
        return OpenSSL::PKey.read(SPKI_PREFIX + public_key).verify(nil, raw, message) if native?
        Ed25519.verify(raw, message, public_key)
      rescue ArgumentError, OpenSSL::PKey::PKeyError
        false
      end

      def public_pem(public_key)
        "-----BEGIN PUBLIC KEY-----\n#{base64(SPKI_PREFIX + public_key)}\n-----END PUBLIC KEY-----\n"
      end

      def key_id(public_key)
        sha256(SPKI_PREFIX + public_key)
      end

      def public_key_from_pem(pem)
        match = PEM.match(pem.to_s)
        raise ArgumentError, "Invalid public key." unless match
        der = unbase64(match[1].gsub(/\s+/, ""))
        raise ArgumentError, "Invalid Ed25519 public key." unless der.bytesize == 44 && der.byteslice(0, 12) == SPKI_PREFIX
        der.byteslice(12, 32)
      end

      def secure_equal?(left, right)
        left = left.b
        right = right.b
        return false unless left.bytesize == right.bytesize
        difference = 0
        left.bytes.zip(right.bytes) { |a, b| difference |= a ^ b }
        difference.zero?
      end

      def verifier(secret, salt)
        base64(OpenSSL::PKCS5.pbkdf2_hmac(secret.to_s.b, salt, 120_000, 32, OpenSSL::Digest::SHA256.new))
      end
    end
  end
end
