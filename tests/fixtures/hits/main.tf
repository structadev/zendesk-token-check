# token = "comment"
provider "zendesk" {
  account = "acme"
  email   = var.zendesk_email
  token   = var.zd_secret
}
