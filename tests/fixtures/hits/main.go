package main

import "github.com/nukosuke/go-zendesk/zendesk"

func main() {
	client, _ := zendesk.NewClient(nil)
	client.SetSubdomain("acme")
	// client.SetCredential(zendesk.NewAPITokenCredential("a@b.c", "comment"))
	client.SetCredential(zendesk.NewAPITokenCredential(email, token))
}
