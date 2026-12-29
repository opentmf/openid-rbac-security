package org.opentmf.onestack;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.util.ArrayList;
import java.util.List;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The application {@code OneStackOnTheClassPathIT} starts in a process of its own. It asks itself
 * for one path, without a token and then with each token it was given, prints the answers and ends.
 *
 * <p>It is outside {@code org.opentmf.security}, so that the component scan of the other tests'
 * application does not find it. It names no type of either web stack.
 */
@SpringBootApplication
@RestController
public class OneStackApplication {

  /** Comes before the answers in the output. */
  public static final String ANSWERS = "answers: ";

  /** The property that carries the tokens, separated by commas. */
  public static final String TOKENS = "one-stack.tokens";

  @GetMapping("/car")
  public String car() {
    return "a car";
  }

  public static void main(String[] args) throws Exception {
    try (ConfigurableApplicationContext context =
        SpringApplication.run(OneStackApplication.class, args)) {
      Environment environment = context.getEnvironment();
      URI car = URI.create(
          "http://localhost:" + environment.getRequiredProperty("local.server.port") + "/car");
      HttpClient client = HttpClient.newHttpClient();
      List<Integer> answers = new ArrayList<>();
      answers.add(client.send(HttpRequest.newBuilder(car).build(), BodyHandlers.discarding())
          .statusCode());
      for (String token : environment.getRequiredProperty(TOKENS, String[].class)) {
        HttpRequest request =
            HttpRequest.newBuilder(car).header("Authorization", "Bearer " + token).build();
        answers.add(client.send(request, BodyHandlers.discarding()).statusCode());
      }
      System.out.println(ANSWERS + answers);
    }
    // The reactive server leaves threads behind that would keep the process alive.
    System.exit(0);
  }
}
