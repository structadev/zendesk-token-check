require 'zendesk_api'
=begin
config.token = "block comment, ignored"
=end
client = ZendeskAPI::Client.new do |config|
  config.url = "https://acme.zendesk.com/api/v2"
  config.username = ENV["ZD_USER"]
  config.token = ENV["ZD_SECRET"] # config.token = "trailing comment"
end
auth = "#{email}/token:#{token}"
