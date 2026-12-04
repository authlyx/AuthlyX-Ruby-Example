require_relative "lib/authlyx/version"

Gem::Specification.new do |spec|
  spec.name = "authlyx"
  spec.version = AuthlyX::VERSION
  spec.summary = "Official Ruby SDK for AuthlyX V3"
  spec.description = "Signed sign-in, sessions, app values, features, metadata, scripts and offline access for AuthlyX apps."
  spec.authors = ["AuthlyX"]
  spec.homepage = "https://authlyx.dev"
  spec.license = "Nonstandard"
  spec.required_ruby_version = ">= 2.7"
  spec.files = Dir["lib/**/*.rb"] + ["README.md", "LICENSE.txt"]
  spec.require_paths = ["lib"]
  spec.metadata = {
    "documentation_uri" => "https://docs.authlyx.dev",
    "rubygems_mfa_required" => "true"
  }
end
