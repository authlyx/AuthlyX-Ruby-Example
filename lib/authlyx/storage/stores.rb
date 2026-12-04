class AuthlyX
  class MemoryStore
    def initialize
      @values = {}
      @lock = Mutex.new
    end

    def load(name)
      @lock.synchronize { @values[name] }
    end

    def save(name, value)
      @lock.synchronize { @values[name] = value.dup }
    end

    def delete(name)
      @lock.synchronize { @values.delete(name) }
    end
  end

  class FileStore
    LIMIT = 1_048_576

    def initialize(directory)
      raise ArgumentError, "Choose a storage directory." if directory.to_s.empty?
      @directory = File.expand_path(directory)
      FileUtils.mkdir_p(@directory, mode: 0o700)
    end

    def load(name)
      value = read(name)
      value&.force_encoding(Encoding::UTF_8)
    end

    def save(name, value)
      write(name, value)
    end

    def delete(name)
      FileUtils.rm_f(path(name))
    end

    private

    def path(name)
      File.join(@directory, "#{OpenSSL::Digest::SHA256.hexdigest(name)}.dat")
    end

    def read(name)
      file = path(name)
      return nil unless File.file?(file)
      raise IOError, "Protected state is too large." if File.size(file) > LIMIT
      File.binread(file)
    end

    def write(name, value)
      file = path(name)
      temporary = "#{file}.#{SecureRandom.hex(8)}.tmp"
      File.open(temporary, File::WRONLY | File::CREAT | File::EXCL | File::BINARY, 0o600) do |stream|
        stream.write(value)
        stream.flush
        stream.fsync
      end
      File.rename(temporary, file)
    ensure
      FileUtils.rm_f(temporary) if temporary && File.exist?(temporary)
    end
  end

  class WindowsProtectedStore < FileStore
    def initialize(directory)
      raise ArgumentError, "WindowsProtectedStore requires Windows. Supply a platform-protected store." unless Internal::Platform.windows?
      super
      crypt32 = Fiddle.dlopen("crypt32.dll")
      kernel32 = Fiddle.dlopen("kernel32.dll")
      signature = [Fiddle::TYPE_VOIDP] * 5 + [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP]
      @protect = Fiddle::Function.new(crypt32["CryptProtectData"], signature, Fiddle::TYPE_INT)
      @unprotect = Fiddle::Function.new(crypt32["CryptUnprotectData"], signature, Fiddle::TYPE_INT)
      @free = Fiddle::Function.new(kernel32["LocalFree"], [Fiddle::TYPE_VOIDP], Fiddle::TYPE_VOIDP)
    end

    def load(name)
      value = read(name)
      value && crypt(name, value, false).force_encoding(Encoding::UTF_8)
    end

    def save(name, value)
      write(name, crypt(name, value, true))
    end

    private

    def crypt(name, value, protect)
      input_data = value.b
      entropy_data = name.b
      input = blob(input_data)
      entropy = blob(entropy_data)
      output = "\0".b * blob_size
      function = protect ? @protect : @unprotect
      raise IOError, "Protected state could not be read or saved." if function.call(input, nil, entropy, nil, nil, 1, output).zero?
      size, pointer = unpack(output)
      begin
        Fiddle::Pointer.new(pointer).to_s(size)
      ensure
        @free.call(pointer)
      end
    end

    def blob_size
      Fiddle::SIZEOF_VOIDP == 8 ? 16 : 8
    end

    def blob(data)
      address = Fiddle::Pointer[data].to_i
      Fiddle::SIZEOF_VOIDP == 8 ? [data.bytesize, address].pack("L x4 Q") : [data.bytesize, address].pack("L L")
    end

    def unpack(output)
      Fiddle::SIZEOF_VOIDP == 8 ? output.unpack("L x4 Q") : output.unpack("L L")
    end
  end
end
