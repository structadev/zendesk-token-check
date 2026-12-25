const zendesk = require('node-zendesk');
// const old = zendesk.createClient({ username: u, token: 'in-a-comment' });
const client = zendesk.createClient({
  username: process.env.ZD_USER,
  token: process.env.ZD_KEY,
  subdomain: 'acme',
});
const oauthClient = zendesk.createClient({ token: accessToken, oauth: true, subdomain: 'acme' });
const header = 'Basic ' + Buffer.from(`${email}/token:${apiToken}`).toString('base64');
/* block comment: `${email}/token:${apiToken}` */
