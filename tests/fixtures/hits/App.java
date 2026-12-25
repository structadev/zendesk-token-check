import org.zendesk.client.v2.Zendesk;

class App {
  Zendesk zd = new Zendesk.Builder("https://acme.zendesk.com")
      .setUsername(user)
      .setToken(secret) // or .setPassword("...")
      .build();
}
