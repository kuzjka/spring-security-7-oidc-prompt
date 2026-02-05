package ua.kuzjka.example;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.reactive.AutoConfigureWebTestClient;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.URI;

import static org.junit.jupiter.api.Assertions.*;


@SpringBootTest
@AutoConfigureMockMvc
@AutoConfigureWebTestClient
public class OidcPromptTest {
    @Autowired
    private WebTestClient client;

    @Test
    public void oidcPromptNoneTest() {
        EntityExchangeResult<Void> result = client
                .get().uri(uriBuilder -> uriBuilder
                        .path("/oauth2/authorize")
                        .queryParam("client_id", "client")
                        .queryParam("response_type", "code")
                        .queryParam("scope", "openid")
                        .queryParam("redirect_uri", "/silent-refresh.html")
                        .queryParam("prompt", "none")
                        .build())
                .exchange()
                .expectStatus().is3xxRedirection()
                .expectBody().isEmpty();

        URI location = result.getResponseHeaders().getLocation();
        assertNotNull(location);

        UriComponents uriComponents = UriComponentsBuilder.fromUri(location).build();
        assertEquals("/silent-refresh.html", uriComponents.getPath());

        String error = uriComponents.getQueryParams().getFirst("error");
        assertEquals("login_required", error);
    }
}
