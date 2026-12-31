import java.util.List;
import org.apache.maven.artifact.versioning.ComparableVersion;
import org.eclipse.aether.util.version.GenericVersionScheme;
import org.eclipse.aether.version.Version;
import org.eclipse.aether.version.VersionScheme;

/** Prints how Maven orders the versions in args, and what it selects from each range. */
public class Order {
    static final List<String> RANGES = List.of(
            "[5.3.39]", "[5.3,5.3.39]", "[5.3.39,5.3.40)", "[5.3.39.1-pharos,5.3.40)", "[5.3,5.4)");

    public static void main(String[] args) throws Exception {
        VersionScheme scheme = new GenericVersionScheme();
        for (int i = 1; i < args.length; i++) {
            int comparable = new ComparableVersion(args[i - 1]).compareTo(new ComparableVersion(args[i]));
            int resolver = scheme.parseVersion(args[i - 1]).compareTo(scheme.parseVersion(args[i]));
            boolean lower = comparable < 0 && resolver < 0;
            System.out.println(args[i - 1] + (lower ? " < " : " is not < ") + args[i]);
        }
        for (String range : RANGES) {
            Version highest = null;
            for (String arg : args) {
                Version version = scheme.parseVersion(arg);
                if (scheme.parseVersionConstraint(range).containsVersion(version)
                        && (highest == null || version.compareTo(highest) > 0)) {
                    highest = version;
                }
            }
            System.out.println(range + " -> " + highest);
        }
    }
}
