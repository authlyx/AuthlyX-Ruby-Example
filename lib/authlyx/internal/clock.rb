class AuthlyX
  module Internal
    class Clock
      TIME = /\A(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d{1,9}))?Z\z/.freeze

      def self.wall
        (Time.now.to_r * 1000).floor
      end

      def self.monotonic
        Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end

      def self.parse(value)
        match = TIME.match(value.to_s)
        raise ArgumentError, "Invalid time." unless match
        seconds = Time.utc(match[1].to_i, match[2].to_i, match[3].to_i, match[4].to_i, match[5].to_i, match[6].to_i).to_i
        seconds * 1000 + (match[7] || "").ljust(3, "0")[0, 3].to_i
      end

      attr_reader :anchor_wall

      def initialize
        @server = 0
        @monotonic = 0.0
        @anchor_wall = 0
      end

      def anchor(server_time)
        @server = server_time
        @monotonic = Clock.monotonic
        @anchor_wall = Clock.wall
      end

      def anchored?
        @server.positive?
      end

      def now
        return Clock.wall unless anchored?
        @server + ((Clock.monotonic - @monotonic) * 1000).floor
      end
    end
  end
end
