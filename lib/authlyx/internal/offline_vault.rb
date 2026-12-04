class AuthlyX
  module Internal
    class OfflineVault
      MAXIMUM_WINDOW = 2_592_000_000

      def self.slot(kind, username, license_key)
        value = case kind
                when "user" then username.to_s.strip.downcase
                when "license" then license_key.to_s.strip
                else ""
                end
        Crypto.sha256("#{kind}\n#{value}")
      end

      def initialize(store:, prefix:, offline_keys:, installation_hash:, clock:)
        @store = store
        @prefix = prefix
        @offline_keys = offline_keys
        @installation_hash = installation_hash
        @clock = clock
      end

      def slots
        saved = @store.load("#{@prefix}.offline")
        value = saved && JsonCodec.decode(saved)
        value.is_a?(Hash) && value["slots"].is_a?(Array) ? value["slots"].select { |item| item.is_a?(String) } : []
      rescue StandardError
        []
      end

      def load(slot)
        saved = @store.load(name(slot))
        value = saved && JsonCodec.decode(saved)
        value.is_a?(Hash) ? value : nil
      rescue StandardError
        nil
      end

      def save(slot, record)
        persist(slot, record)
        current = slots
        current << slot unless current.include?(slot)
        save_slots(current)
      end

      def persist(slot, record)
        @store.save(name(slot), JsonCodec.encode(record))
      end

      def forget(slot)
        return if slot.nil? || slot.empty?
        @store.delete(name(slot))
        save_slots(slots.reject { |item| item == slot })
      end

      def record_now(record)
        return @clock.now if @clock.anchored?
        record["trustedTime"].to_i + Clock.wall - record["localTime"].to_i
      end

      def valid?(record)
        return false if record.nil? || Clock.wall < @clock.anchor_wall || !record["localTime"].is_a?(Integer) || Clock.wall < record["localTime"]
        permit = record["permit"]
        return false unless permit.is_a?(Hash) && permit["signedPayload"].is_a?(String) && permit["signature"].is_a?(String)
        return false if permit["signedPayload"].bytesize > 4096
        claims = JsonCodec.decode(permit["signedPayload"])
        return false unless claims.is_a?(Hash) && claims["keyId"].is_a?(String)
        pem = @offline_keys[claims["keyId"]]
        return false unless pem.is_a?(String)
        key = Crypto.public_key_from_pem(pem)
        return false unless Crypto.key_id(key) == claims["keyId"] && Crypto.verify(permit["signature"], permit["signedPayload"], key)
        issued = claims["issuedAt"]
        expires = claims["expiresAt"]
        return false unless issued.is_a?(Integer) && expires.is_a?(Integer)
        now = record_now(record)
        claims["type"] == "authlyx.offline.v1" &&
          claims["appId"] == record["appId"] &&
          claims["subjectId"] == record["identityId"] &&
          claims["installationKeyHash"] == @installation_hash &&
          issued <= now && now < expires &&
          expires - issued > 0 && expires - issued <= MAXIMUM_WINDOW &&
          now >= record["trustedTime"].to_i
      rescue StandardError
        false
      end

      private

      def name(slot)
        "#{@prefix}.offline.#{slot}"
      end

      def save_slots(list)
        if list.empty?
          @store.delete("#{@prefix}.offline")
        else
          @store.save("#{@prefix}.offline", JsonCodec.encode("slots" => list))
        end
      end
    end
  end
end
