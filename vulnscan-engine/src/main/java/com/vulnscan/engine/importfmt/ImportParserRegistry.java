package com.vulnscan.engine.importfmt;

import com.vulnscan.core.spi.ImportFormatParser;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 348 — Registry of {@link ImportFormatParser} plugins (10 high-value formats).
 */
@Service
public class ImportParserRegistry {

    public static final String CUE =
            "Import parser SPI v1 — pluggable report formats; not DefectDojo 200+ parser parity";

    private final List<ImportFormatParser> parsers;

    public ImportParserRegistry(List<ImportFormatParser> parsers) {
        this.parsers = parsers == null ? List.of() : List.copyOf(parsers);
    }

    public ImportFormatParser resolve(String format) {
        if (format == null || format.isBlank()) return null;
        String key = format.trim().toLowerCase(Locale.ROOT);
        for (ImportFormatParser p : parsers) {
            if (key.equals(p.formatId().toLowerCase(Locale.ROOT))) return p;
            for (String a : p.aliases()) {
                if (key.equals(a.toLowerCase(Locale.ROOT))) return p;
            }
        }
        return null;
    }

    public Map<String, Object> list() {
        List<Map<String, Object>> items = new ArrayList<>();
        for (ImportFormatParser p : parsers) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("formatId", p.formatId());
            row.put("aliases", p.aliases());
            row.put("displayName", p.displayName());
            row.put("family", p.family());
            items.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("parsers", items);
        out.put("wave", 348);
        out.put("cue", CUE);
        return out;
    }

    public List<ImportFormatParser> all() {
        return parsers;
    }
}
