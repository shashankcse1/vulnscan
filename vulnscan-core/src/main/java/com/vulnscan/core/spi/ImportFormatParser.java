package com.vulnscan.core.spi;

import java.util.List;
import java.util.Map;

/**
 * Wave 348 — Universal import parser SPI v1.
 * Plugins turn scanner report bytes into FindingDraft lists.
 */
public interface ImportFormatParser {

    /** Primary format id, e.g. {@code sarif}, {@code trivy-json}. */
    String formatId();

    /** Alternate ids accepted by {@code options.format}. */
    default List<String> aliases() {
        return List.of();
    }

    String displayName();

    /** Tool family: SAST, SCA, DAST, CSPM, RUNTIME, SECRETS, IAC, GENERIC. */
    String family();

    boolean canParse(String jsonOrXmlSample);

    List<FindingDraft> parse(byte[] content, Map<String, String> options) throws Exception;
}
