<?php
use Zendesk\API\HttpClient as ZendeskAPI;
$client = new ZendeskAPI($subdomain);
# $client->setAuth('basic', ['username' => $u, 'token' => 'comment']);
$client->setAuth('basic', ['username' => $username, 'token' => $token]);
