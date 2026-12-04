class AuthlyX
  ENDPOINT = "https://api.authlyx.dev".freeze

  RESPONSE_KEYS = {
    "2318305346828e7b61e0447bfc4b3daac50dcda1b425814120ee3d6947609052" => "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAaXXIKXRn0uPJ16wc4SX1GLArAGTAPeVhreGxp4f9/6Q=\n-----END PUBLIC KEY-----\n"
  }.freeze

  OFFLINE_KEYS = {
    "d3ea94e9f098eece181306689713c9f4d984c0321948fbd0007ef471bcf5b7d2" => "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA7d2GrJ8SIUFor6bZuXo0NCX2k9SkHVz5PxOZDut3ydk=\n-----END PUBLIC KEY-----\n"
  }.freeze

  SCRIPT_KEYS = {
    "5aec455eb0b10697" => "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA0zpUhvFdbX95R1Q0+105MZsJr0IJ/yFTNxSiUwqfFH0=\n-----END PUBLIC KEY-----\n"
  }.freeze

  INVALIDATING = %w[
    SESSION_EXPIRED ACCESS_REVOKED APP_PAUSED ACCESS_EXPIRED ACCESS_DENIED IP_BLACKLISTED IP_NOT_WHITELISTED
    SID_BLACKLISTED SID_NOT_WHITELISTED VERSION_NOT_ALLOWED HASH_NOT_ALLOWED COUNTRY_BLOCKED VPN_NOT_ALLOWED
    DEVICE_NOT_ALLOWED INVALID_CREDENTIALS APP_DISABLED IP_BLOCKED SID_BLOCKED UPDATE_REQUIRED VERSION_MISMATCH
    INVALID_HASH VPN_BLOCKED USER_BANNED USER_SUSPENDED USER_EXPIRED LICENSE_BANNED LICENSE_PAUSED LICENSE_EXPIRED
    MOTHERBOARD_BANNED MOTHERBOARD_PAUSED MOTHERBOARD_EXPIRED PROCESSOR_BANNED PROCESSOR_PAUSED PROCESSOR_EXPIRED
  ].freeze

  OPTIONS = %i[
    endpoint system_id storage response_keys offline_keys script_keys build_hash request_timeout retry_limit
    heartbeat allow_local_http update_prompt ca_bundle on_connection on_session_invalidated
  ].freeze

  attr_reader :connection

  def initialize(app_key, version, **options)
    unknown = options.keys - OPTIONS
    raise ArgumentError, "Unknown option: #{unknown.first}" unless unknown.empty?
    raise ArgumentError, "Provide your AppKey and app version." if app_key.to_s.empty? || version.to_s.empty?
    budget = Float(options.fetch(:request_timeout, 8.0))
    retry_limit = options.fetch(:retry_limit, 2)
    heartbeat = options.fetch(:heartbeat, :server).to_sym
    raise ArgumentError, "The request timeout must be between 0.1 and 60 seconds." unless budget.between?(0.1, 60)
    raise ArgumentError, "Retry limit must be between zero and five." unless retry_limit.is_a?(Integer) && retry_limit.between?(0, 5)
    raise ArgumentError, "Use server or manual heartbeat mode." unless %i[server manual].include?(heartbeat)
    @app_key = app_key.to_s
    @version = version.to_s
    @endpoint = origin(options.fetch(:endpoint, ENDPOINT), options.fetch(:allow_local_http, true))
    @system_id = (options.key?(:system_id) ? options[:system_id] : Internal::Platform.system_id).to_s
    raise ArgumentError, "Provide a system ID." if @system_id.empty?
    @build_hash = options.fetch(:build_hash, "").to_s
    @automatic = heartbeat == :server
    @update_prompt = options.fetch(:update_prompt, true)
    @script_keys = options.fetch(:script_keys, SCRIPT_KEYS)
    @on_connection = options[:on_connection]
    @on_invalidated = options[:on_session_invalidated]
    response_keys = options.fetch(:response_keys, RESPONSE_KEYS)
    raise ArgumentError, "Provide at least one trusted response key." if response_keys.nil? || response_keys.empty?
    @store = options.key?(:storage) ? options[:storage] : WindowsProtectedStore.new(Internal::Platform.storage_directory)
    raise ArgumentError, "Storage must respond to load, save and delete." unless %i[load save delete].all? { |name| @store.respond_to?(name) }
    @connection = "disconnected"
    @lock = Monitor.new
    @wake = @lock.new_cond
    @clock = Internal::Clock.new
    @transport = Internal::Transport.new(
      endpoint: @endpoint, response_keys: response_keys, budget: budget, retry_limit: retry_limit,
      clock: @clock, ca_bundle: options[:ca_bundle], on_state: method(:state)
    )
    @user = {}
    @token = nil
    @deadline = 0
    @offline = nil
    @offline_session = false
    @update_offered = false
    @logging_out = false
    @closed = false
    @heartbeat_thread = nil
    @heartbeat_seconds = 600
    @jitter_seconds = 15
    installation_hash = load_installation
    prefix = "authlyx.v3." + Internal::Crypto.sha256("#{@endpoint}/\n#{@app_key}\n#{@system_id}")
    @vault = Internal::OfflineVault.new(
      store: @store, prefix: prefix, offline_keys: options.fetch(:offline_keys, OFFLINE_KEYS),
      installation_hash: installation_hash, clock: @clock
    )
  end

  def user_data
    UserData.new(@user)
  end

  alias userData user_data

  def init(&completed)
    dispatch(completed) { initialize_session }
  end

  def login(username_or_license, password = nil, &completed)
    dispatch(completed) do
      password.nil? ? sign_in("license", "", "", username_or_license.to_s) : sign_in("user", username_or_license.to_s, password.to_s, "")
    end
  end

  def license_login(license_key, &completed)
    dispatch(completed) { sign_in("license", "", "", license_key.to_s) }
  end

  def device_login(&completed)
    dispatch(completed) { sign_in("device", "", "", "") }
  end

  def register_user(username, password, license_key, &completed)
    dispatch(completed) { sign_in("register", username.to_s, password.to_s, license_key.to_s) }
  end

  def change_password(current_password, new_password, &completed)
    dispatch(completed) { synchronized_request("/v3/account/password", { "currentPassword" => current_password, "newPassword" => new_password }) }
  end

  def redeem_license(license_key, &completed)
    dispatch(completed) { synchronized_request("/v3/licenses/redeem", { "licenseKey" => license_key }) }
  end

  def log(message, &completed)
    dispatch(completed) { synchronized_request("/v3/logs/add", { "message" => message }) }
  end

  def get_variable(name, &completed)
    dispatch(completed) do
      result = protected_request("/v3/data/get", { "name" => name }, true)
      result.with_data(result.data.is_a?(Hash) ? result.data["value"] : nil)
    end
  end

  def update_variable(name, value, &completed)
    dispatch(completed) { protected_request("/v3/data/set", { "name" => name, "value" => value }, false) }
  end

  def get_features(&completed)
    dispatch(completed) { protected_request("/v3/features/list", {}, true) }
  end

  def get_feature(name, &completed)
    dispatch(completed) { protected_request("/v3/features/get", { "name" => name }, true) }
  end

  def check_feature(name, &completed)
    dispatch(completed) { protected_request("/v3/features/check", { "name" => name }, true) }
  end

  def get_all_metadata(&completed)
    dispatch(completed) { protected_request("/v3/metadata/list", {}, true) }
  end

  def get_metadata(key = nil, &completed)
    dispatch(completed) { protected_request("/v3/metadata/get", key.nil? ? {} : { "key" => key }, true) }
  end

  def check_metadata(key, &completed)
    dispatch(completed) { protected_request("/v3/metadata/check", { "key" => key }, true) }
  end

  def set_metadata(key, value, &completed)
    dispatch(completed) { protected_request("/v3/metadata/set", { "key" => key, "value" => value }, false) }
  end

  def send_webhook(event, data, &completed)
    dispatch(completed) { protected_request("/v3/webhooks/send", { "event" => event, "data" => data }, false) }
  end

  def get_script(name, revision = nil, &completed)
    dispatch(completed) do
      payload = { "name" => name }
      payload["revision"] = revision unless revision.nil?
      result = protected_request("/v3/scripts/get", payload, true)
      raise Error.new("SCRIPT_INVALID", "The script could not be verified.", "security") unless valid_script?(result.data, name, revision)
      result
    end
  end

  def check_session(&completed)
    dispatch(completed) { session_check }
  end

  alias on_resume check_session

  def save_offline_access(&completed)
    dispatch(completed) { save_offline }
  end

  def offline_access?
    @lock.synchronize do
      next offline_ready? if @offline_session
      @vault.slots.any? { |slot| valid_record?(@vault.load(slot)) }
    end
  end

  def access?
    return false if @closed || @logging_out
    (@token && @deadline > @clock.now) || @lock.synchronize { offline_ready? }
  end

  def logout(&completed)
    dispatch(completed) do
      @logging_out = true
      stop_heartbeat
      @lock.synchronize do
        begin
          request("/v3/session/logout", {}, auth: true) if @token
          Result.new(true, "SIGNED_OUT", "Signed out.")
        ensure
          @token = nil
          @deadline = 0
          @user = {}
          clear_offline
          @slot = nil
          @credential = nil
        end
      end
    end
  end

  def close
    return if @closed
    @closed = true
    stop_heartbeat
    @lock.synchronize do
      @token = nil
      @deadline = 0
      @user = {}
    end
    state("disposed")
  end

  private

  def dispatch(completed, &work)
    return work.call unless completed
    Thread.new do
      result = begin
        work.call
      rescue Error => error
        Result.new(false, error.code, error.message, error.data, error.request_id)
      rescue StandardError => error
        Result.new(false, "CLIENT_ERROR", error.message)
      end
      completed.call(result)
    end
  end

  def origin(value, allow_local_http)
    uri = URI.parse(value.to_s)
    host = uri.host.to_s.delete("[]").downcase
    local = %w[127.0.0.1 localhost ::1].include?(host)
    valid = !host.empty? && ["", "/"].include?(uri.path.to_s) && uri.query.nil? && uri.fragment.nil? && uri.userinfo.nil? &&
            (uri.scheme == "https" || (allow_local_http && uri.scheme == "http" && local))
    raise ArgumentError, "Use an HTTPS API origin. HTTP is limited to explicit loopback testing." unless valid
    "#{uri.scheme.downcase}://#{value.to_s[%r{\A[^:]+://([^/?#]*)}, 1]}"
  rescue URI::InvalidURIError
    raise ArgumentError, "Use an HTTPS API origin. HTTP is limited to explicit loopback testing."
  end

  def load_installation
    name = "authlyx.v3.installation." + Internal::Crypto.sha256("#{@endpoint}/\n#{@system_id}")
    saved = @store.load(name)
    seed = saved.nil? ? Internal::Crypto.random_bytes(32) : Internal::Crypto.unbase64(saved)
    raise ArgumentError, "Invalid installation key." unless seed.bytesize == 32
    @store.save(name, Internal::Crypto.base64(seed)) if saved.nil?
    @seed = seed
    public_key = Internal::Crypto.public_key(seed)
    @public_pem = Internal::Crypto.public_pem(public_key)
    Internal::Crypto.key_id(public_key)
  rescue StandardError
    raise Error.new("STORAGE_INVALID", "Protected SDK state could not be read or saved.", "storage")
  end

  def state(value)
    return if @connection == value
    @connection = value
    @on_connection&.call(value)
  rescue StandardError
    nil
  end

  def request(path, data, auth: false, retry_allowed: false)
    raise Error.new("DISPOSED", "This client is closed.", "cancelled") if @closed
    raise Error.new("NOT_SIGNED_IN", "Sign in before using this feature.", "server") if auth && !@token
    body = Internal::JsonCodec.encode(data)
    authorize = nil
    if auth
      token = @token
      authorize = lambda do |nonce, timestamp|
        proof = {
          "type" => "authlyx.request.v3", "method" => "POST", "path" => path, "bodySha256" => Internal::Crypto.sha256(body),
          "nonce" => nonce, "timestamp" => timestamp, "tokenHash" => Internal::Crypto.sha256(token)
        }
        {
          "Authorization" => "Bearer #{token}",
          "X-AuthlyX-Timestamp" => timestamp,
          "X-AuthlyX-Signature" => Internal::Crypto.sign(Internal::JsonCodec.encode(proof), @seed)
        }
      end
    end
    @transport.send_request(path, body, authorize, retry_allowed)
  rescue Error => error
    case error.kind
    when "security"
      state("untrusted")
      invalidate(error)
    when "network"
      state("disconnected")
    else
      invalidate(error) if auth && INVALIDATING.include?(error.code)
    end
    raise
  end

  def synchronized_request(path, data)
    @lock.synchronize { request(path, data, auth: true) }
  end

  def protected_request(path, data, retry_allowed)
    @lock.synchronize do
      lease(request("/v3/session/check", {}, auth: true, retry_allowed: true).data) if @token && @deadline <= @clock.now
      request(path, data, auth: true, retry_allowed: retry_allowed)
    end
  end

  def session_check
    @lock.synchronize do
      result = request("/v3/session/check", {}, auth: true, retry_allowed: true)
      lease(result.data)
      result
    end
  end

  def initialize_session
    @lock.synchronize { request("/v3/initialize", { "appKey" => @app_key, "version" => @version }, retry_allowed: true) }
  rescue Error => error
    if error.kind == "network"
      return Result.new(true, "OFFLINE_MODE", "You are offline. Sign in with the account you saved offline access for.", {}) if offline_access?
      return Result.new(false, error.code, "Could not connect to AuthlyX. Check your internet connection.", nil, error.request_id)
    end
    raise unless error.kind == "server"
    offer_update(error.data, error.code, error.message, true)
    Result.new(false, error.code, error.message, error.data, error.request_id)
  end

  def sign_in(kind, username, password, license_key)
    @lock.synchronize do
      raise Error.new("ALREADY_SIGNED_IN", "Sign out before starting another session.", "server") if @token || @offline_session
      @logging_out = false
      begin
        challenge = request("/v3/challenge", { "appKey" => @app_key, "installationPublicKey" => @public_pem }).data
      rescue Error => error
        raise if error.kind != "network" || kind == "register"
        return offline_sign_in(kind, username, password, license_key)
      end
      operation = {
        "type" => kind, "appKey" => @app_key, "version" => @version, "sid" => @system_id, "hash" => @build_hash,
        "username" => username, "password" => password, "licenseKey" => license_key, "device" => Internal::Platform.device
      }
      signature = Internal::Crypto.sign(Internal::JsonCodec.encode("challenge" => challenge["payload"], "operation" => operation), @seed)
      result = request("/v3/login", operation.merge("challengeId" => challenge["challengeId"], "signature" => signature))
      data = result.data
      identity = data["identity"].is_a?(Hash) ? data["identity"] : {}
      type = identity["type"]
      license = identity["licenseKey"].to_s.empty? ? (type == "license" ? identity["name"].to_s : "") : identity["licenseKey"]
      @user = identity.merge(
        "Username" => type == "user" ? identity["name"].to_s : "",
        "LicenseKey" => license,
        "SID" => identity["systemId"],
        "Email" => identity["email"],
        "Plan" => identity["plan"],
        "ExpiryDate" => identity["expiry"],
        "Country" => identity["country"],
        "IpAddress" => identity["ipAddress"],
        "DeviceLimit" => identity["deviceLimit"]
      )
      @app_id = Internal::JsonCodec.decode(challenge["payload"])["appId"]
      @identity_id = data["identityId"]
      @session_id = data["sessionId"]
      @token = data["token"]
      kind = "user" if kind == "register"
      @slot = Internal::OfflineVault.slot(kind, username, license_key)
      salt = Internal::Crypto.random_bytes(16)
      @credential = {
        "kind" => kind,
        "salt" => Internal::Crypto.base64(salt),
        "verifier" => kind == "device" ? "" : Internal::Crypto.verifier(kind == "user" ? password : license_key, salt)
      }
      lease(data)
      public_data = data.reject { |name, _| name == "token" }
      start_heartbeat
      offer_update(public_data, result.code, result.message, false)
      result.with_data(public_data)
    end
  end

  def offline_sign_in(kind, username, password, license_key)
    slot = Internal::OfflineVault.slot(kind, username, license_key)
    record = @vault.load(slot)
    unless record && valid_record?(record)
      @vault.forget(slot) if record
      raise Error.new("OFFLINE_UNAVAILABLE", "Could not connect to AuthlyX, and this PC has no saved offline access for that account. Check your internet connection and try again.", "network")
    end
    if kind != "device"
      salt = Internal::Crypto.unbase64(record["salt"].to_s)
      actual = Internal::Crypto.verifier(kind == "user" ? password : license_key, salt)
      unless Internal::Crypto.secure_equal?(actual, record["verifier"].to_s)
        raise Error.new("INVALID_CREDENTIALS", "Username or password is incorrect.", "server") if kind == "user"
        raise Error.new("LICENSE_NOT_FOUND", "License not found.", "server")
      end
    end
    @clock.anchor(@vault.record_now(record)) unless @clock.anchored?
    @app_id = record["appId"]
    @identity_id = record["identityId"]
    @slot = slot
    @offline = record
    @offline_session = true
    @user = record["userData"].is_a?(Hash) ? record["userData"] : {}
    persist
    Result.new(true, "OFFLINE_ACCESS", "Signed in with saved offline access. Online features are unavailable until you reconnect.", { "offline" => true, "identity" => @user })
  end

  def lease(data)
    deadline = begin
      data.is_a?(Hash) && data["accessDeadline"].is_a?(String) ? Internal::Clock.parse(data["accessDeadline"]) : 0
    rescue ArgumentError
      0
    end
    if deadline <= 0 || deadline > @clock.now + 7_200_100
      error = Error.new("LEASE_INVALID", "The session deadline is invalid.", "security")
      invalidate(error)
      raise error
    end
    @deadline = deadline
    %w[features featureValues metadata].each { |key| @user = @user.merge(key => data[key]) if data.key?(key) }
    @heartbeat_seconds = data.fetch("heartbeatSeconds", 600).to_i.clamp(1, 3600)
    @jitter_seconds = data.fetch("jitterSeconds", 15).to_i.clamp(0, 15)
  end

  def save_offline
    @lock.synchronize do
      raise Error.new("NOT_SIGNED_IN", "Sign in online before saving offline access.", "server") unless @token && @credential
      challenge = request("/v3/offline/challenge", {}, auth: true).data
      proof = { "challenge" => challenge["payload"], "operation" => { "action" => "offlinePermit", "sessionId" => @session_id } }
      result = request("/v3/offline/permit", {
        "challengeId" => challenge["challengeId"],
        "signature" => Internal::Crypto.sign(Internal::JsonCodec.encode(proof), @seed)
      }, auth: true)
      record = {
        "appId" => @app_id, "identityId" => @identity_id, "kind" => @credential["kind"], "salt" => @credential["salt"],
        "verifier" => @credential["verifier"], "permit" => result.data, "trustedTime" => @clock.now,
        "localTime" => Internal::Clock.wall, "userData" => @user
      }
      raise Error.new("OFFLINE_INVALID", "The offline permit could not be verified.", "security") unless valid_record?(record)
      begin
        @vault.save(@slot, record)
      rescue StandardError
        raise Error.new("STORAGE_INVALID", "Could not save protected offline state.", "storage")
      end
      result
    end
  end

  def valid_script?(data, name, revision)
    return false unless data.is_a?(Hash) && data["signedPayload"].is_a?(String) && data["signature"].is_a?(String) && data["content"].is_a?(String)
    manifest = Internal::JsonCodec.decode(data["signedPayload"])
    return false unless manifest.is_a?(Hash)
    now = @clock.now
    if manifest.key?("issuedAt") || manifest.key?("expiresAt")
      issued = manifest["issuedAt"]
      expires = manifest["expiresAt"]
      return false unless issued.is_a?(Integer) && expires.is_a?(Integer)
      return false if issued > now + 30_000 || expires <= now || expires <= issued
    end
    if manifest.key?("minimumRevision")
      return false unless manifest["minimumRevision"].is_a?(Integer) && manifest["revision"].is_a?(Integer) && manifest["revision"] >= manifest["minimumRevision"]
    end
    pem = @script_keys[manifest["keyId"].to_s]
    return false unless pem.is_a?(String) && Internal::Crypto.verify(data["signature"], data["signedPayload"], Internal::Crypto.public_key_from_pem(pem))
    Internal::JsonCodec.equal?(data["manifest"], manifest) &&
      manifest["appId"] == @app_id &&
      manifest["name"] == name &&
      (revision.nil? || revision == manifest["revision"]) &&
      manifest["sha256"] == Internal::Crypto.sha256(data["content"]) &&
      manifest["bytes"] == data["content"].bytesize
  rescue ArgumentError, TypeError
    false
  end

  def valid_record?(record)
    !@closed && !@logging_out && @vault.valid?(record)
  end

  def offline_ready?
    return false unless @offline_session && valid_record?(@offline)
    persist
    true
  rescue StandardError
    @offline = nil
    @offline_session = false
    false
  end

  def persist
    @offline = @offline.merge("trustedTime" => @vault.record_now(@offline), "localTime" => Internal::Clock.wall)
    @vault.persist(@slot, @offline)
  end

  def clear_offline
    @offline = nil
    @offline_session = false
    @vault.forget(@slot)
  rescue StandardError
    nil
  end

  def invalidate(error)
    @token = nil
    @deadline = 0
    @user = {}
    stop_heartbeat unless Thread.current == @heartbeat_thread
    clear_offline
    @on_invalidated&.call(error)
  rescue StandardError
    nil
  end

  def start_heartbeat
    stop_heartbeat
    return unless @automatic && !@closed && @token
    @heartbeat_thread = Thread.new do
      Thread.current.report_on_exception = false
      while @token && !@closed && !@logging_out
        delay = [@heartbeat_seconds + (SecureRandom.random_number * 2 - 1) * @jitter_seconds, 1].max
        @lock.synchronize { @wake.wait(delay) }
        break if Thread.current[:stop] || !@token || @closed || @logging_out
        begin
          session_check
        rescue Error
          nil
        end
      end
    end
  end

  def stop_heartbeat
    thread = @heartbeat_thread
    @heartbeat_thread = nil
    return unless thread && thread != Thread.current
    thread[:stop] = true
    @lock.synchronize { @wake.broadcast }
    thread.join(5) unless @lock.mon_owned?
  end

  def offer_update(data, code, message, wait)
    return unless @update_prompt && Internal::Platform.windows? && data.is_a?(Hash) && data["update"].is_a?(Hash)
    update = data["update"]
    url = update["url"].is_a?(String) && update["url"].match?(%r{\Ahttps?://}) ? update["url"] : ""
    required = %w[UPDATE_REQUIRED VERSION_MISMATCH].include?(code)
    unless required
      return if @update_offered || data["updateAvailable"] != true || url.empty?
      @update_offered = true
    end
    latest = update["version"].is_a?(String) ? update["version"] : ""
    notes = update["notes"].is_a?(String) ? update["notes"] : ""
    body = required ? message.dup : "Version #{latest} is available."
    body << "\n\nYour version: #{@version}"
    body << "\nLatest version: #{latest}" unless latest.empty?
    body << "\n\n#{notes}" unless notes.empty?
    body << "\n\nOpen the download page?" unless url.empty?
    title = { "UPDATE_REQUIRED" => "Update required", "VERSION_MISMATCH" => "Version not supported" }.fetch(code, "Update available")
    prompt = Thread.new { Internal::Platform.show_update(title, body, url) }
    prompt.join if wait
  end
end
