package org.opentmf.security;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarFile;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.opentmf.onestack.OneStackApplication;
import org.opentmf.security.util.TestIssuer;

/**
 * Starts an application in a process of its own, with only one web stack on its class path, as
 * every adopter has it.
 *
 * <p>{@code StackIsolationTest} cannot see a class of this library that loads one of the other
 * stack: the {@code FilteredClassLoader} hides classes from Spring, but the library's own classes
 * come from the class loader above it, which finds both stacks.
 */
class OneStackOnTheClassPathIT {

  private static final long TIMEOUT_SECONDS = 120;

  private static final List<String> SERVLET_STACK = List.of(
      "jakarta/servlet/Servlet.class",
      "org/springframework/web/servlet/DispatcherServlet.class");

  private static final List<String> REACTIVE_STACK = List.of(
      "org/springframework/web/reactive/DispatcherHandler.class",
      "reactor/netty/http/server/HttpServer.class",
      "reactor/core/publisher/Mono.class");

  @TempDir Path directory;

  @Test
  void aReactiveApplication_startsAndAnswers_withoutTheServletApi() throws Exception {
    assertThat(outputWithout(SERVLET_STACK))
        .contains(OneStackApplication.ANSWERS + "[401, 403, 200]");
  }

  @Test
  void aServletApplication_startsAndAnswers_withoutReactor() throws Exception {
    assertThat(outputWithout(REACTIVE_STACK))
        .contains(OneStackApplication.ANSWERS + "[401, 403, 200]");
  }

  private String outputWithout(List<String> stack) throws Exception {
    TestIssuer issuer = TestIssuer.create("one-stack", "https://one-stack.example.test");
    Path output = directory.resolve("output.txt");
    Process process = new ProcessBuilder(
        Path.of(System.getProperty("java.home"), "bin", "java").toString(),
        "-XX:TieredStopAtLevel=1", "-cp", classPathWithout(stack),
        OneStackApplication.class.getName(),
        // The other tests' application.yml is on the class path too; this name has no file.
        "--spring.config.name=one-stack",
        "--server.port=0",
        "--opentmf.security.issuers[0].issuer=" + issuer.getIssuer(),
        "--opentmf.security.issuers[0].jwk-set-uri=" + issuer.getJwkSetUri(),
        "--opentmf.security.authorities-claim=groups",
        "--opentmf.security.secure-endpoints[0].method=GET",
        "--opentmf.security.secure-endpoints[0].path=/car",
        "--opentmf.security.secure-endpoints[0].roles=read",
        "--" + OneStackApplication.TOKENS + "=" + String.join(",",
            issuer.mint(claims -> claims.claim("groups", List.of("write"))),
            issuer.mint(claims -> claims.claim("groups", List.of("read")))))
        .redirectErrorStream(true)
        .redirectOutput(output.toFile())
        .start();
    try {
      assertThat(process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)).as("ends in time").isTrue();
    } finally {
      process.destroyForcibly();
    }
    return Files.readString(output);
  }

  /** This process's class path without the jars that hold one of the classes. */
  private static String classPathWithout(List<String> classes) {
    List<String> all = List.of(System.getProperty("java.class.path").split(File.pathSeparator));
    assertThat(classes).as("classes to leave out")
        .allMatch(name -> all.stream().anyMatch(entry -> holds(entry, name)));
    return all.stream()
        .filter(entry -> classes.stream().noneMatch(name -> holds(entry, name)))
        .collect(Collectors.joining(File.pathSeparator));
  }

  private static boolean holds(String entry, String name) {
    if (!Files.isRegularFile(Path.of(entry))) {
      return false;
    }
    try (JarFile jar = new JarFile(entry)) {
      return jar.getEntry(name) != null;
    } catch (IOException e) {
      throw new IllegalStateException(entry, e);
    }
  }
}
