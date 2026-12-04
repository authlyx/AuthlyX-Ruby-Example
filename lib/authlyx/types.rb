class AuthlyX
  class Error < StandardError
    attr_reader :code, :kind, :status, :request_id, :data

    def initialize(code, message, kind, status: 0, request_id: "", data: nil)
      super(message)
      @code = code
      @kind = kind
      @status = status
      @request_id = request_id.to_s
      @data = data
    end
  end

  class Result
    attr_reader :code, :message, :data, :request_id

    def initialize(success, code, message, data = nil, request_id = "")
      @success = success
      @code = code
      @message = message
      @data = data
      @request_id = request_id.to_s
    end

    def ok?
      @success
    end

    alias success? ok?

    def failed?
      !@success
    end

    def with_data(data)
      Result.new(@success, @code, @message, data, @request_id)
    end

    def inspect
      "#<AuthlyX::Result #{@code}>"
    end
  end

  class UserData
    include Enumerable

    def initialize(values = {})
      @values = values.dup.freeze
    end

    def [](key)
      @values[key.to_s]
    end

    def each(&block)
      @values.each(&block)
    end

    def empty?
      @values.empty?
    end

    def size
      @values.size
    end

    def to_h
      @values.dup
    end

    def method_missing(name, *arguments)
      key = name.to_s
      return @values[key] if arguments.empty? && @values.key?(key)
      return nil if arguments.empty? && !key.end_with?("=", "!", "?")
      super
    end

    def respond_to_missing?(name, include_private = false)
      @values.key?(name.to_s) || super
    end
  end
end
