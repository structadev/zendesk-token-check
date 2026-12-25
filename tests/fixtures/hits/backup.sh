#!/bin/bash
# curl -u old@example.com/token:commented https://acme.zendesk.com  (comment, ignored)
curl -s -u "$ZD_EMAIL/token:$ZD_API_TOKEN" "https://acme.zendesk.com/api/v2/incremental/tickets.json?start_time=0"
curl -u jane.doe@example.com/token:6wiIBWbGkBMo1mRDMuVwkw1EPsNkeUj95PIz2akv https://acme.zendesk.com/api/v2/users.json
curl -H "Authorization: Basic amFuZUBleGFtcGxlLmNvbS90b2tlbjo2d2lJQldiR2tCTW8xbVJETXVWd2t3MUVQc05rZVVqOTVQSXoyYWt2" https://acme.zendesk.com/api/v2/groups.json
