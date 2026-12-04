# AuthlyX Ruby SDK

Official Ruby SDK and console example for AuthlyX V3 (3.1.0).

Full documentation: https://docs.authlyx.dev

## Requirements

- Ruby 2.7, 3.0, 3.1, 3.2, 3.3, 3.4 or 4.0
- No gems beyond the standard library

Ed25519 uses OpenSSL when your Ruby supports it, and a built-in implementation otherwise, so older Ruby builds work without extra setup.

Tested on Windows with Ruby 2.7.8 and 4.0.10.

## Run the example

Put your app key and version in `example.rb`:

```ruby
app = AuthlyX.new("YOUR_APP_KEY", "1.0.0")
```

Then run it:

```bat
ruby example.rb
```

You can find your app key under your app's credentials in the [dashboard](https://dash.authlyx.dev).

## Add it to your own project

With Bundler, point your Gemfile at this folder:

```ruby
gem "authlyx", path: "vendor/AuthlyX-Ruby-Example"
```

Without Bundler, add the `lib` folder to the load path:

```ruby
$LOAD_PATH.unshift(File.expand_path("vendor/AuthlyX-Ruby-Example/lib", __dir__))
require "authlyx"

app = AuthlyX.new("YOUR_APP_KEY", "1.0.0")
connected = app.init
puts connected.ok? ? "Connected" : connected.message
```

## Signing in

```ruby
app.login("YOUR_USERNAME", "YOUR_PASSWORD")
app.login("YOUR_LICENSE_KEY")
app.device_login
```

Device login signs in the current Windows user without a form. The device has to be approved in your app first. See [Device login](https://docs.authlyx.dev/guides/device-login).

After signing in, the account details are in `user_data`:

```ruby
username = app.user_data.Username
plan = app.user_data["Plan"]
expiry = app.user_data.ExpiryDate
```

Every method has its own page with examples under [SDK methods](https://docs.authlyx.dev/sdks/methods/login).

## Running in the background

Every method also takes a block. With a block, the call runs on its own thread and the block receives the `Result`. A failure arrives as a failed `Result` instead of an exception:

```ruby
app.login(license_key) do |result|
  puts result.ok? ? "Welcome" : result.message
end
```

Calls are processed one at a time, so you can make them from any thread.

## Options

Options are keyword arguments. Every option is optional on Windows.

| Option | Default | Meaning |
| --- | --- | --- |
| `system_id` | Windows user SID | Required on Linux and macOS |
| `storage` | `AuthlyX::WindowsProtectedStore` | Where the installation key and offline access are saved. Required on Linux and macOS. |
| `request_timeout` | `8.0` | Seconds allowed for each call, including retries |
| `retry_limit` | `2` | Retries for temporary network and server errors, from 0 to 5 |
| `heartbeat` | `:server` | `:server` checks the session in the background at the server interval. `:manual` leaves it to you. |
| `update_prompt` | `true` | Shows the Windows update box when an update is available or required |
| `ca_bundle` | none | A CA bundle file for HTTPS, if your Ruby has none configured |
| `on_connection` | none | Called with `online`, `disconnected`, `untrusted` or `disposed` |
| `on_session_invalidated` | none | Called with the `AuthlyX::Error` that ended the session |

On Linux and macOS, choose a store and a system ID. For example, on Linux:

```ruby
app = AuthlyX.new(
  "YOUR_APP_KEY", "1.0.0",
  system_id: File.read("/etc/machine-id").strip,
  storage: AuthlyX::FileStore.new("/var/lib/your-app/authlyx")
)
```

`FileStore` writes files readable only by the current user. `MemoryStore` keeps nothing after the process ends. You can also pass any object with `load`, `save` and `delete` methods.

Call `app.close` when your app exits to stop the background session check.

## Starting up and updates

`init` returns one of these codes:

| Code | Success | Meaning |
| --- | --- | --- |
| `APP_INITIALIZED` | Yes | Connected. Continue to sign-in. |
| `OFFLINE_MODE` | Yes | No internet, but this PC has saved offline access. |
| `NETWORK_...` | No | No internet and nothing saved. Offer to try again. |
| `UPDATE_REQUIRED` | No | This version is older than the one set in your dashboard. |
| `VERSION_MISMATCH` | No | This version is newer than the dashboard version and is not allowed. |

The failed result's `data["update"]` has `version`, `notes` and `url`. More in [Updates](https://docs.authlyx.dev/guides/updates) and [Allowed Versions](https://docs.authlyx.dev/guides/allowed-versions).

## Offline access

Once someone is signed in, saving offline access stores a signed permit on that PC:

```ruby
app.save_offline_access
available = app.offline_access?
```

If they open your app later without internet, `init` succeeds with the code `OFFLINE_MODE`, and they sign in with the same username and password or license key. Each permit belongs to one app and one account, and signing out removes it. More in [Offline access](https://docs.authlyx.dev/guides/offline).

## Errors

A failed call gives you a code and a message you can show to the user. `init` returns a `Result` even without internet. Other calls raise `AuthlyX::Error`:

```ruby
begin
  app.login(username, password)
rescue AuthlyX::Error => error
  puts "#{error.code}: #{error.message}"
end
```

`error.kind` is `server`, `network`, `security` or `storage`. All codes are listed in [Errors](https://docs.authlyx.dev/api-reference/errors).

## License

See `LICENSE.txt`.
