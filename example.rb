$LOAD_PATH.unshift(File.expand_path("lib", __dir__))
require "authlyx"
require "io/console"

class ExampleConsole
  MENU = [
    "  1  Account details          6  Check session",
    "  2  Read a variable          7  Send a log",
    "  3  Update a variable        8  Save offline access",
    "  4  Features and metadata    9  Sign out",
    "  5  Fetch a script           0  Exit"
  ].freeze

  def initialize(app)
    @app = app
    @interactive = $stdin.tty? && $stdout.tty?
  end

  def run
    notice = connect
    return if notice.nil?
    notice = @app.access? ? main_menu(notice) : sign_in(notice) until notice.nil?
  end

  private

  def connect
    loop do
      title("Connecting...")
      result = @app.init
      return result.code == "OFFLINE_MODE" ? result.message : "" if result.ok?
      title("Could not connect")
      puts result.message, "", "  1  Try again", "  0  Exit", ""
      return nil unless ask("Choose") == "1"
    end
  end

  def sign_in(notice)
    title("Sign in")
    puts notice, "" unless notice.empty?
    puts "  1  Username and password", "  2  License key", "  3  This device", "  0  Exit", ""
    choice = ask("Choose")
    return nil if choice.empty? || choice == "0"
    result = case choice
             when "1" then @app.login(ask("Username"), ask_password)
             when "2" then @app.login(ask("License key"))
             when "3" then @app.device_login
             else return "Choose 1, 2, 3 or 0."
             end
    result.ok? ? "" : result.message
  rescue AuthlyX::Error => error
    error.message
  end

  def main_menu(notice)
    user = @app.user_data
    title("Signed in as #{text(user.name)}  |  #{text(user.plan)} plan  |  Expires #{expiry(user.expiry)}")
    puts notice, "" unless notice.empty?
    puts MENU, ""
    choice = ask("Choose")
    begin
      case choice
      when "", "0" then return nil
      when "1" then show_account
      when "2" then read_variable
      when "3" then update_variable
      when "4" then show_features
      when "5" then show_script
      when "6" then report("Session", @app.check_session)
      when "7" then report("Send a log", @app.log(ask("Log message")))
      when "8" then report("Offline access", @app.save_offline_access)
      when "9"
        @app.logout
        return "You are signed out."
      else return "Choose one of the listed options."
      end
    rescue AuthlyX::Error => error
      title("Something went wrong")
      puts error.message
    end
    puts
    ask("Press Enter to go back")
    ""
  end

  def read_variable
    name = ask("Variable name")
    result = @app.get_variable(name)
    title("Variable")
    row("Name", name)
    row("Value", text(result.data))
  end

  def update_variable
    name = ask("Variable name")
    report("Update a variable", @app.update_variable(name, ask("New value")))
  end

  def show_features
    features = @app.get_features
    metadata = @app.get_all_metadata
    title("Features and metadata")
    show_list("Features", features.data["features"], "No features on this plan.")
    puts
    show_list("Metadata", metadata.data["metadata"], "No metadata.")
  end

  def show_script
    name = ask("Script name")
    result = @app.get_script(name)
    title("Script: #{name}")
    puts text(result.data["content"])
  end

  def show_account
    user = @app.user_data
    title("Account details")
    row({ "license" => "License key", "device" => "Device" }.fetch(user.type, "Username"), text(user.name))
    row("License key", user.licenseKey) if user.type != "license" && !user.licenseKey.to_s.empty?
    row("Email", text(user.email))
    row("Plan", text(user.plan))
    row("Expires", expiry(user.expiry))
    row("Device limit", user.deviceLimit == 0 ? "Unlimited" : text(user.deviceLimit))
    row("Registered", time(user.registeredAt))
    row("Last sign-in", time(user.lastLogin))
    row("System ID", text(user.systemId))
    row("IP address", text(user.ipAddress))
    row("Country", text(user.country))
  end

  def show_list(heading, values, empty)
    puts heading
    if values.nil? || values.empty?
      puts "  #{empty}"
      return
    end
    values.each { |key, value| row(key.to_s, text(value)) }
  end

  def report(heading, result)
    title(heading)
    puts result.message
  end

  def title(value)
    print "\e[2J\e[H" if @interactive
    puts "AuthlyX  |  Ruby example", "", value, ""
  end

  def row(label, value)
    puts "  #{label.ljust(16)}#{value}"
  end

  def ask(label)
    print "#{label}: "
    line = $stdin.gets
    exit(0) if line.nil?
    line.strip
  end

  def ask_password
    return ask("Password") unless @interactive
    print "Password: "
    line = $stdin.noecho(&:gets)
    puts
    line.to_s.strip
  end

  def text(value)
    case value
    when nil, "" then "-"
    when true then "Yes"
    when false then "No"
    when Hash, Array then JSON.generate(value)
    else value.to_s
    end
  end

  def time(value)
    value.is_a?(String) && value.length >= 16 ? "#{value[0, 10]} #{value[11, 5]} UTC" : text(value)
  end

  def expiry(value)
    value.nil? ? "Never" : text(value.to_s[0, 10])
  end
end

app = AuthlyX.new("test_09f6d82a741beb5078fbb11b49c178b3e03ec556a5d130fc", "1.0.0")
begin
  ExampleConsole.new(app).run
ensure
  app.close
end
