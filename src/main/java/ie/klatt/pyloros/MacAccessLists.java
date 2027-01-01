package ie.klatt.pyloros;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Access lists on macOS ({@code chmod +a}). They can let another account change a file although its
 * owner and mode look safe, and Java has no API for them there. So {@code /bin/ls} prints them.
 */
final class MacAccessLists {
    // -d: the directory itself, -e: access lists, -n: UUIDs, because account names can contain spaces.
    private static final List<String> LIST = List.of("/bin/ls", "-lden", "--");

    // For example " 0: FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000046 inherited allow write,append"
    private static final Pattern ENTRY_START = Pattern.compile("^\\s+\\d+:.*");
    private static final Pattern ENTRY =
            Pattern.compile("^\\s+\\d+: \\S+ (?:inherited )?(allow|deny) (\\S+)$");

    /** Everything that is not here, also a right that this version does not know, counts as a change. */
    private static final Set<String> HARMLESS = Set.of(
            "read", "list", "execute", "search", "readattr", "readextattr", "readsecurity", "synchronize",
            "file_inherit", "directory_inherit", "limit_inherit", "only_inherit");

    private MacAccessLists() {}

    static boolean isMacOsName(String osName) {
        return osName.toLowerCase(Locale.ROOT).startsWith("mac");
    }

    /** Refuses the paths if an access list lets anybody change one of them. Does nothing on other systems. */
    static void check(List<Path> paths) throws IOException {
        check(paths, System.getProperty("os.name", ""), LIST, 30_000);
    }

    static void check(List<Path> paths, String osName, List<String> listCommand, long timeoutMillis)
            throws IOException {
        if (!isMacOsName(osName)) {
            return;
        }
        List<String> command = new ArrayList<>(listCommand);
        paths.forEach(path -> command.add(path.toString()));
        ProcessBuilder builder = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD);
        builder.environment().clear();
        builder.environment().put("LC_ALL", "C");
        Process process = builder.start();
        String output;
        try (InputStream in = process.getInputStream()) {
            // Unlike waitFor, this also works in a thread that has been interrupted. An output that does
            // not fit into the pipe also ends here: ls then waits for a reader, and the time runs out.
            process.onExit().completeOnTimeout(process, timeoutMillis, TimeUnit.MILLISECONDS).join();
            if (process.isAlive() || process.exitValue() != 0) {
                throw new SecurityException("access lists of the library location are not readable");
            }
            output = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
        } finally {
            process.destroyForcibly();
        }
        // A path with a line break can add lines here, but it cannot hide one.
        if (output.lines().anyMatch(MacAccessLists::allowsChanges)) {
            throw new SecurityException("an access list lets others change the library location");
        }
    }

    /** Whether a line of the output is an entry that allows more than reading, or one of unknown form. */
    static boolean allowsChanges(String line) {
        if (!ENTRY_START.matcher(line).matches()) {
            return false;
        }
        Matcher entry = ENTRY.matcher(line);
        if (!entry.matches()) {
            return true;
        }
        return entry.group(1).equals("allow") && !HARMLESS.containsAll(List.of(entry.group(2).split(",")));
    }
}
