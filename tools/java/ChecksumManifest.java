import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class ChecksumManifest {
    public static void main(String[] args) throws IOException, NoSuchAlgorithmException {
        Path root = Path.of(args.length == 0 ? "." : args[0]);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        try (var stream = Files.walk(root)) {
            stream.filter(Files::isRegularFile)
                .sorted()
                .forEach(path -> {
                    try {
                        byte[] hash = digest.digest(Files.readAllBytes(path));
                        System.out.println(HexFormat.of().formatHex(hash) + "  " + root.relativize(path));
                    } catch (IOException ex) {
                        System.err.println("Skipping unreadable file " + path + ": " + ex.getMessage());
                    }
                });
        }
    }
}
