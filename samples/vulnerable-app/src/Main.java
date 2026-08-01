import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

public class Main {
    private static final Logger log = LogManager.getLogger(Main.class);

    public static void main(String[] args) throws Exception {
        // Hardcoded secret in source (should be detected as HARDCODED)
        String password = "SuperSecret123!";
        String apiKey = "sk_live_example_key_do_not_use_12";

        Runtime.getRuntime().exec("echo " + args[0]);

        // Printing / logging secrets in code (should be detected as PRINTED_OR_LOGGED)
        System.out.println(password);
        System.out.println("apiKey=" + apiKey);
        log.info("started");
    }
}
