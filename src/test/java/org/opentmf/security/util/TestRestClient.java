package org.opentmf.security.util;

import java.net.URI;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * The HTTP client of the servlet ITs. It returns every response, whatever its status, so a test
 * asserts on a {@code 4xx} or {@code 5xx} the way it does on a {@code 200}.
 */
public class TestRestClient {

  private final RestClient restClient = RestClient.builder()
      .requestFactory(new JdkClientHttpRequestFactory())
      .defaultStatusHandler(status -> true, (request, response) -> { /* the test asserts it */ })
      .build();

  public ResponseEntity<String> get(String url) {
    return exchange(url, HttpMethod.GET, HttpEntity.EMPTY);
  }

  public ResponseEntity<String> exchange(String url, HttpMethod method, HttpEntity<?> entity) {
    return exchange(URI.create(url), method, entity);
  }

  public ResponseEntity<String> exchange(URI uri, HttpMethod method, HttpEntity<?> entity) {
    RestClient.RequestBodySpec request = restClient.method(method).uri(uri)
        .headers(headers -> headers.putAll(entity.getHeaders()));
    if (entity.getBody() != null) {
      request.body(entity.getBody());
    }
    return request.retrieve().toEntity(String.class);
  }
}
