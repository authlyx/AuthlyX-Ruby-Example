class AuthlyX
  module Internal
    module JsonCodec
      ESCAPES = {
        "\"" => "\\\"",
        "\\" => "\\\\",
        "\b" => "\\b",
        "\f" => "\\f",
        "\n" => "\\n",
        "\r" => "\\r",
        "\t" => "\\t"
      }.freeze

      module_function

      def encode(value)
        output = +""
        write(output, value)
        output
      end

      def decode(text)
        JSON.parse(text)
      rescue JSON::ParserError, TypeError
        raise ArgumentError, "Invalid JSON."
      end

      def equal?(left, right)
        if left.is_a?(Hash) && right.is_a?(Hash)
          return false unless left.size == right.size
          left.all? { |key, value| right.key?(key) && equal?(value, right[key]) }
        elsif left.is_a?(Array) && right.is_a?(Array)
          left.size == right.size && left.each_index.all? { |index| equal?(left[index], right[index]) }
        elsif left.is_a?(Numeric) && right.is_a?(Numeric)
          left == right
        else
          left.class == right.class && left == right
        end
      end

      def write(output, value)
        case value
        when Hash
          output << "{"
          value.each_with_index do |(key, item), index|
            output << "," if index.positive?
            write_string(output, key.to_s)
            output << ":"
            write(output, item)
          end
          output << "}"
        when Array
          output << "["
          value.each_with_index do |item, index|
            output << "," if index.positive?
            write(output, item)
          end
          output << "]"
        when String, Symbol
          write_string(output, value.to_s)
        when Integer
          output << value.to_s
        when Float
          raise ArgumentError, "Numbers sent to AuthlyX must be finite." unless value.finite?
          output << (value == value.floor && value.abs < 1e21 ? value.to_i.to_s : value.to_s)
        when true
          output << "true"
        when false
          output << "false"
        when nil
          output << "null"
        else
          raise ArgumentError, "Values sent to AuthlyX must be JSON values."
        end
      end

      def write_string(output, value)
        text = value.encoding == Encoding::UTF_8 ? value : value.dup.force_encoding(Encoding::UTF_8)
        raise ArgumentError, "Text sent to AuthlyX must be valid UTF-8." unless text.valid_encoding?
        output << "\""
        text.each_char do |character|
          escaped = ESCAPES[character]
          if escaped
            output << escaped
          elsif character.ord < 0x20
            output << format("\\u%04x", character.ord)
          else
            output << character
          end
        end
        output << "\""
      end
    end
  end
end
