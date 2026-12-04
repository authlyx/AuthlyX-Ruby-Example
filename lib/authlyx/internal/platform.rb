class AuthlyX
  module Internal
    module Platform
      CHASSIS = {
        [8, 9, 10, 14, 31, 32] => "Windows laptop",
        [30] => "Windows tablet",
        [17, 23, 28, 29] => "Windows server",
        [3, 4, 5, 6, 7, 13, 15, 16, 24, 35, 36] => "Windows desktop"
      }.freeze

      module_function

      def windows?
        RbConfig::CONFIG["host_os"].match?(/mswin|mingw|cygwin/)
      end

      def system_id
        raise ArgumentError, "Supply a platform system ID through the system_id option." unless windows?
        whoami = File.join(ENV.fetch("SystemRoot", "C:/Windows"), "System32", "whoami.exe")
        output, status = Open3.capture2(whoami, "/user", "/fo", "csv", "/nh")
        sid = status.success? && output[/S-1-\d+(?:-\d+)+/]
        raise ArgumentError, "Could not read the Windows user SID." unless sid
        sid
      end

      def storage_directory
        base = ENV["LOCALAPPDATA"]
        raise ArgumentError, "LOCALAPPDATA is unavailable. Supply a storage option." if base.nil? || base.empty?
        File.join(base, "AuthlyX", "v3")
      end

      def device
        name = windows? ? ENV["COMPUTERNAME"].to_s : Socket.gethostname.to_s
        kind = windows? ? "Windows" : ""
        baseboard = ""
        uuid = ""
        if windows?
          begin
            kind, baseboard, uuid = firmware(kind)
          rescue StandardError
            baseboard = ""
            uuid = ""
          end
        end
        { "name" => text(name), "type" => kind, "baseboard" => text(baseboard), "uuid" => text(uuid) }
      end

      def show_update(title, body, url)
        return unless windows?
        user32 = Fiddle.dlopen("user32.dll")
        message_box = Fiddle::Function.new(user32["MessageBoxW"], [Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
        flags = (url.empty? ? 0x0 : 0x4) | 0x40 | 0x40000 | 0x10000
        return unless message_box.call(nil, wide(body), wide(title), flags) == 6 && !url.empty?
        shell32 = Fiddle.dlopen("shell32.dll")
        execute = Fiddle::Function.new(shell32["ShellExecuteW"], [Fiddle::TYPE_VOIDP] * 5 + [Fiddle::TYPE_INT], Fiddle::TYPE_VOIDP)
        execute.call(nil, wide("open"), wide(url), nil, nil, 1)
      rescue StandardError
        nil
      end

      def wide(value)
        (value.encode(Encoding::UTF_16LE) + "\0".encode(Encoding::UTF_16LE)).b
      end

      def firmware(kind)
        kernel32 = Fiddle.dlopen("kernel32.dll")
        read = Fiddle::Function.new(kernel32["GetSystemFirmwareTable"], [Fiddle::TYPE_INT, Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
        size = read.call(0x52534D42, 0, nil, 0)
        return [kind, "", ""] if size <= 8
        buffer = "\0".b * size
        return [kind, "", ""] unless read.call(0x52534D42, 0, buffer, size) == size
        parse_smbios(buffer, kind)
      end

      def parse_smbios(data, kind)
        finish = [data.bytesize, 8 + data.byteslice(4, 4).unpack1("V")].min
        position = 8
        baseboard = ""
        uuid = ""
        while position + 4 <= finish
          table = data.getbyte(position)
          header = data.getbyte(position + 1)
          break if header < 4 || position + header > finish
          strings_end = data.index("\0\0".b, position + header) || finish
          strings = data.byteslice(position + header, strings_end - position - header).split("\0".b)
          if table == 1 && header >= 0x18
            raw = data.byteslice(position + 8, 16)
            hex = (raw.byteslice(0, 4).reverse + raw.byteslice(4, 2).reverse + raw.byteslice(6, 2).reverse + raw.byteslice(8, 8)).unpack1("H*").upcase
            uuid = [hex[0, 8], hex[8, 4], hex[12, 4], hex[16, 4], hex[20, 12]].join("-")
          elsif table == 2 && header >= 8 && baseboard.empty?
            index = data.getbyte(position + 7)
            baseboard = index.positive? && index <= strings.size ? strings[index - 1] : ""
          elsif table == 3 && header >= 6 && kind == "Windows"
            chassis = data.getbyte(position + 5) & 0x7F
            kind = CHASSIS.find { |values, _| values.include?(chassis) }&.last || "Windows"
          end
          position = strings_end + 2
          break if table == 127
        end
        [kind, baseboard, uuid]
      end

      def text(value)
        value.to_s.b.each_char.select { |character| character >= " " && character <= "~" && !"\"<>&\\".include?(character) }.join.strip[0, 100]
      end
    end
  end
end
