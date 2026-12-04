class AuthlyX
  module Internal
    module Ed25519
      P = 2**255 - 19
      L = 2**252 + 27_742_317_777_372_353_535_851_937_790_883_648_493
      D = (-121_665 * 121_666.pow(P - 2, P)) % P
      SQRT_MINUS_ONE = 2.pow((P - 1) / 4, P)
      BASE_Y = (4 * 5.pow(P - 2, P)) % P
      IDENTITY = [0, 1, 1, 0].freeze

      module_function

      def public_key(seed)
        scalar, = expand(seed)
        encode(multiply(base, scalar))
      end

      def sign(message, seed)
        scalar, prefix = expand(seed)
        public_key = encode(multiply(base, scalar))
        r = digest(prefix + message) % L
        encoded_r = encode(multiply(base, r))
        k = digest(encoded_r + public_key + message) % L
        s = (r + k * scalar) % L
        encoded_r + to_bytes(s)
      end

      def verify(signature, message, public_key)
        return false unless signature.bytesize == 64 && public_key.bytesize == 32
        point = decode(public_key)
        r = decode(signature.byteslice(0, 32))
        return false if point.nil? || r.nil?
        s = from_bytes(signature.byteslice(32, 32))
        return false if s >= L
        k = digest(signature.byteslice(0, 32) + public_key + message) % L
        left = multiply(base, s)
        right = add(r, multiply(point, k))
        encode(left) == encode(right)
      end

      def expand(seed)
        hash = OpenSSL::Digest::SHA512.digest(seed)
        scalar = from_bytes(hash.byteslice(0, 32))
        scalar &= (1 << 254) - 8
        scalar |= 1 << 254
        [scalar, hash.byteslice(32, 32)]
      end

      def digest(value)
        from_bytes(OpenSSL::Digest::SHA512.digest(value))
      end

      def base
        @base ||= begin
          x = recover_x(BASE_Y, 0)
          [x, BASE_Y, 1, (x * BASE_Y) % P].freeze
        end
      end

      def add(left, right)
        x1, y1, z1, t1 = left
        x2, y2, z2, t2 = right
        a = ((y1 - x1) * (y2 - x2)) % P
        b = ((y1 + x1) * (y2 + x2)) % P
        c = (2 * t1 * t2 * D) % P
        d = (2 * z1 * z2) % P
        e = b - a
        f = d - c
        g = d + c
        h = b + a
        [(e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P]
      end

      def multiply(point, scalar)
        result = IDENTITY
        addend = point
        while scalar.positive?
          result = add(result, addend) if scalar.odd?
          addend = add(addend, addend)
          scalar >>= 1
        end
        result
      end

      def encode(point)
        x, y, z, = point
        inverse = z.pow(P - 2, P)
        x = (x * inverse) % P
        y = (y * inverse) % P
        to_bytes(y | ((x & 1) << 255))
      end

      def decode(bytes)
        value = from_bytes(bytes)
        sign = value >> 255
        y = value & ((1 << 255) - 1)
        return nil if y >= P
        x = recover_x(y, sign)
        return nil if x.nil?
        [x, y, 1, (x * y) % P]
      end

      def recover_x(y, sign)
        numerator = (y * y - 1) % P
        denominator = (D * y * y + 1) % P
        candidate = numerator * denominator.pow(P - 2, P) % P
        x = candidate.pow((P + 3) / 8, P)
        x = (x * SQRT_MINUS_ONE) % P unless (x * x - candidate) % P == 0
        return nil unless (x * x - candidate) % P == 0
        return nil if x.zero? && sign == 1
        x = P - x if (x & 1) != sign
        x
      end

      def from_bytes(bytes)
        bytes.unpack1("H*").scan(/../).reverse.join.to_i(16)
      end

      def to_bytes(value)
        [value.to_s(16).rjust(64, "0")].pack("H*").reverse
      end
    end
  end
end
