package net.englandtechnologies.vaultapi.sessionBinding;

import net.englandtechnologies.vaultapi.auth.SessionRepository;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * "No session path can skip binding": there is one way to create a session row, it takes the install key as an argument, and only
 * the two places that create sessions call it. A third caller, or a second overload without the argument, fails here.
 */
class SessionPathsTest {

    private static final Path MAIN = Path.of("src/main/java");

    private static List<Path> sources() throws IOException {
        try (Stream<Path> files = Files.walk(MAIN)) {
            return files.filter(p -> p.toString().endsWith(".java")).toList();
        }
    }

    private static TreeSet<String> filesContaining(String needle) throws IOException {
        TreeSet<String> found = new TreeSet<>();
        for (Path file : sources()) {
            if (Files.readString(file).contains(needle)) {
                found.add(file.getFileName().toString());
            }
        }
        return found;
    }

    @Test
    void theSessionRepositoryHasExactlyOneInsertAndItTakesTheInstallKey() {
        List<Method> inserts = Arrays.stream(SessionRepository.class.getMethods()).filter(m -> m.getName().equals("insert")).toList();
        assertEquals(1, inserts.size());
        assertEquals(8, inserts.getFirst().getParameterCount(), "token hash, user, now, idle end, absolute end, ip, impersonator, install key");
        assertEquals(String.class, inserts.getFirst().getParameterTypes()[7]);
    }

    @Test
    void onlyTheIssuerAndTheSwitchUserCodeInsertSessions() throws IOException {
        assertEquals(new TreeSet<>(List.of("SessionIssuer.java", "AdminService.java")), filesContaining("sessions.insert("));
    }

    @Test
    void onlyTheSignInStepsCallTheIssuer() throws IOException {
        assertEquals(new TreeSet<>(List.of("AuthService.java", "MfaService.java")), filesContaining("issuer.issue("));
    }

    @Test
    void everyCallOfTheIssuerNamesTheInstallKeyItUses() throws IOException {
        for (Path file : sources()) {
            String text = Files.readString(file);
            int at = 0;
            while ((at = text.indexOf("issuer.issue(", at)) >= 0) {
                int end = text.indexOf(");", at);
                String call = text.substring(at, end);
                assertEquals(true, call.contains("installId"), file.getFileName() + ": " + call);
                at = end;
            }
        }
    }

    @Test
    void theRawSqlThatInsertsASessionLivesOnlyInTheRepository() throws IOException {
        TreeSet<String> files = filesContaining("INSERT INTO sessions");
        assertEquals(new TreeSet<>(List.of("SessionRepository.java")), files, files.stream().collect(Collectors.joining(", ")));
    }
}
