package com.vulnscan.engine.cnapp;

import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Canonical container image identity for Phase B agentless joins.
 * Digests are always lower-case {@code sha256:…}; registry refs are normalized.
 */
public final class ImageIdentity {

    private static final Pattern DIGEST = Pattern.compile("(?i)(sha256:[a-f0-9]{64})");
    private static final Pattern SHORT_DIGEST = Pattern.compile("(?i)(sha256:[a-f0-9]{12,63})");
    private static final Pattern ECR = Pattern.compile(
            "(?i)(\\d+)\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/([^@:\\s]+)(?::([^@\\s]+))?(?:@(sha256:[a-f0-9]{64}))?");
    private static final Pattern ACR = Pattern.compile(
            "(?i)([a-z0-9]+)\\.azurecr\\.io/([^@:\\s]+)(?::([^@\\s]+))?(?:@(sha256:[a-f0-9]{64}))?");
    private static final Pattern GAR = Pattern.compile(
            "(?i)([a-z0-9-]+)-docker\\.pkg\\.dev/([^/]+)/([^/]+)/([^@:\\s]+)(?::([^@\\s]+))?(?:@(sha256:[a-f0-9]{64}))?");
    private static final Pattern GCR = Pattern.compile(
            "(?i)((?:gcr\\.io|[a-z0-9.-]+\\.gcr\\.io))/([^@:\\s]+)(?::([^@\\s]+))?(?:@(sha256:[a-f0-9]{64}))?");

    private ImageIdentity() {}

    public record Ref(
            String provider,
            String registry,
            String repository,
            String tag,
            String digest,
            String account,
            String region,
            String canonical
    ) {}

    public static Optional<String> extractDigest(String blob) {
        if (blob == null || blob.isBlank()) return Optional.empty();
        Matcher m = DIGEST.matcher(blob);
        if (m.find()) return Optional.of(m.group(1).toLowerCase(Locale.ROOT));
        Matcher s = SHORT_DIGEST.matcher(blob);
        if (s.find()) return Optional.of(s.group(1).toLowerCase(Locale.ROOT));
        return Optional.empty();
    }

    public static Optional<Ref> parse(String imageOrArn) {
        if (imageOrArn == null || imageOrArn.isBlank()) return Optional.empty();
        String r = imageOrArn.trim();

        Matcher ecr = ECR.matcher(r);
        if (ecr.find()) {
            String digest = ecr.group(5) != null ? ecr.group(5).toLowerCase(Locale.ROOT)
                    : extractDigest(r).orElse(null);
            String repo = ecr.group(3);
            String tag = ecr.group(4);
            String account = ecr.group(1);
            String region = ecr.group(2);
            String registry = account + ".dkr.ecr." + region + ".amazonaws.com";
            String canonical = digest != null ? digest
                    : registry + "/" + repo + (tag != null ? ":" + tag : "");
            return Optional.of(new Ref("aws", registry, repo, tag, digest, account, region, canonical));
        }

        Matcher acr = ACR.matcher(r);
        if (acr.find()) {
            String digest = acr.group(4) != null ? acr.group(4).toLowerCase(Locale.ROOT)
                    : extractDigest(r).orElse(null);
            String registry = acr.group(1) + ".azurecr.io";
            String repo = acr.group(2);
            String tag = acr.group(3);
            String canonical = digest != null ? digest
                    : registry + "/" + repo + (tag != null ? ":" + tag : "");
            return Optional.of(new Ref("azure", registry, repo, tag, digest, "", "", canonical));
        }

        Matcher gar = GAR.matcher(r);
        if (gar.find()) {
            String digest = gar.group(6) != null ? gar.group(6).toLowerCase(Locale.ROOT)
                    : extractDigest(r).orElse(null);
            String registry = gar.group(1) + "-docker.pkg.dev";
            String project = gar.group(2);
            String repoPath = gar.group(3) + "/" + gar.group(4);
            String tag = gar.group(5);
            String canonical = digest != null ? digest
                    : registry + "/" + project + "/" + repoPath + (tag != null ? ":" + tag : "");
            return Optional.of(new Ref("gcp", registry, project + "/" + repoPath, tag, digest, project, gar.group(1), canonical));
        }

        Matcher gcr = GCR.matcher(r);
        if (gcr.find()) {
            String digest = gcr.group(4) != null ? gcr.group(4).toLowerCase(Locale.ROOT)
                    : extractDigest(r).orElse(null);
            String registry = gcr.group(1);
            String repo = gcr.group(2);
            String tag = gcr.group(3);
            String canonical = digest != null ? digest
                    : registry + "/" + repo + (tag != null ? ":" + tag : "");
            return Optional.of(new Ref("gcp", registry, repo, tag, digest, "", "", canonical));
        }

        Optional<String> dig = extractDigest(r);
        if (dig.isPresent()) {
            return Optional.of(new Ref("unknown", "", "", null, dig.get(), "", "", dig.get()));
        }
        return Optional.empty();
    }

    public static boolean looksLikeImageAsset(String assetType, String externalId, String meta) {
        if (assetType != null && assetType.toLowerCase(Locale.ROOT).contains("container-image")) return true;
        if (externalId != null && externalId.toLowerCase(Locale.ROOT).startsWith("sha256:")) return true;
        return meta != null && meta.toLowerCase(Locale.ROOT).contains("imagedigest");
    }
}
