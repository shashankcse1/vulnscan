package com.vulnscan.engine.cnapp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Minimal PDF 1.4 text writer (no external deps) for board digests.
 * Not a full typesetting engine — single-page executive text report.
 */
final class SimplePdfWriter {

    private SimplePdfWriter() {}

    static byte[] fromLines(List<String> lines) {
        List<String> safe = new ArrayList<>();
        for (String line : lines) {
            if (line == null) continue;
            // Helvetica ASCII-ish; strip non-Latin1
            String cleaned = line.replace('\\', '/').replace('(', '[').replace(')', ']');
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < cleaned.length(); i++) {
                char c = cleaned.charAt(i);
                if (c >= 32 && c < 127) b.append(c);
                else if (c == '\t') b.append(' ');
                else b.append('?');
            }
            // wrap long lines
            String s = b.toString();
            while (s.length() > 90) {
                safe.add(s.substring(0, 90));
                s = s.substring(90);
            }
            safe.add(s);
            if (safe.size() > 48) break; // keep one page
        }
        if (safe.isEmpty()) safe.add("VulnScan board digest");

        StringBuilder content = new StringBuilder();
        content.append("BT\n/F1 11 Tf\n14 TL\n50 780 Td\n");
        boolean first = true;
        for (String line : safe) {
            if (!first) content.append("T*\n");
            first = false;
            content.append("(").append(escapePdf(line)).append(") Tj\n");
        }
        content.append("ET\n");
        byte[] stream = content.toString().getBytes(StandardCharsets.US_ASCII);

        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            List<Integer> offsets = new ArrayList<>();
            write(out, "%PDF-1.4\n");
            offsets.add(out.size());
            write(out, "1 0 obj<< /Type /Catalog /Pages 2 0 R >>endobj\n");
            offsets.add(out.size());
            write(out, "2 0 obj<< /Type /Pages /Kids [3 0 R] /Count 1 >>endobj\n");
            offsets.add(out.size());
            write(out, "3 0 obj<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                    + "/Contents 4 0 R /Resources<< /Font<< /F1 5 0 R >> >> >>endobj\n");
            offsets.add(out.size());
            write(out, "4 0 obj<< /Length " + stream.length + " >>stream\n");
            out.write(stream);
            write(out, "\nendstream\nendobj\n");
            offsets.add(out.size());
            write(out, "5 0 obj<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>endobj\n");
            int xref = out.size();
            write(out, "xref\n0 " + (offsets.size() + 1) + "\n");
            write(out, "0000000000 65535 f \n");
            for (int off : offsets) {
                write(out, String.format("%010d 00000 n \n", off));
            }
            write(out, "trailer<< /Size " + (offsets.size() + 1) + " /Root 1 0 R >>\n");
            write(out, "startxref\n" + xref + "\n%%EOF\n");
            return out.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("PDF write failed", e);
        }
    }

    private static String escapePdf(String s) {
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
    }

    private static void write(ByteArrayOutputStream out, String s) throws IOException {
        out.write(s.getBytes(StandardCharsets.US_ASCII));
    }
}
