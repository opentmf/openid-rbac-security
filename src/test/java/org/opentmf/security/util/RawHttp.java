package org.opentmf.security.util;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.stream.Collectors;
import lombok.experimental.UtilityClass;

/**
 * One HTTP request over a plain socket, returned exactly as the server wrote it. The same client
 * serves both stacks, sends header values no HTTP library would let through, and shows the whole
 * answer, so that a test can compare it byte for byte.
 */
@UtilityClass
public class RawHttp {

  private static final int TIMEOUT_MILLIS = 20_000;

  /**
   * Sends one request and reads the answer to its end.
   *
   * @param authorization the {@code Authorization} header's value, or {@code null} for none
   */
  public static String send(int port, String method, String path, String authorization) {
    String request = method + " " + path + " HTTP/1.1\r\n"
        + "Host: localhost\r\n"
        + (authorization == null ? "" : "Authorization: " + authorization + "\r\n")
        + "Connection: close\r\n\r\n";
    try (Socket socket = new Socket("localhost", port)) {
      socket.setSoTimeout(TIMEOUT_MILLIS);
      socket.getOutputStream().write(request.getBytes(StandardCharsets.ISO_8859_1));
      socket.getOutputStream().flush();
      return new String(socket.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** The status code of an answer. */
  public static int status(String answer) {
    return Integer.parseInt(answer.split(" ", 3)[1]);
  }

  /** The answer without its {@code Date} header, the one part that differs between two runs. */
  public static String withoutDate(String answer) {
    return answer.lines()
        .filter(line -> !line.regionMatches(true, 0, "Date:", 0, 5))
        .collect(Collectors.joining("\n"));
  }
}
