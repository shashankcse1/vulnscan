package com.vulnscan.server.api;

import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Access Graph pack smoke tests (Wiz+Veza-inspired identity\u2192resource authorization over the
 * inventory CIEM graph — see {@code AccessGraphService} javadoc for honest scope). Kept resilient
 * like {@link OssDepthApiTest}: checks routes exist and return sane shapes against the demo
 * fixture rather than asserting exact graph-walk output (that lives in {@code AccessGraphServiceTest}).
 */
@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:accessgraph;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true",
        "vulnscan.builtin.license-policy="
})
class AccessGraphApiTest {

    @Autowired
    MockMvc mvc;

    private static final String FIXTURE = """
            {
              "assets": [
                {"provider":"aws","type":"ec2","externalId":"i-pub-web","name":"web-public",
                 "region":"us-east-1","accountId":"111122223333","public":true},
                {"provider":"aws","type":"iam-role","externalId":"arn:aws:iam::111122223333:role/AdminRole",
                 "name":"AdminRole","region":"global","accountId":"111122223333","public":false,
                 "metadata":{"AdministratorAccess":true}},
                {"provider":"aws","type":"s3","externalId":"s3://pii-demo","name":"pii-demo",
                 "region":"us-east-1","accountId":"111122223333","public":true,
                 "tags":{"classification":["PII"]}}
              ],
              "edges": [
                {"from":"i-pub-web","to":"arn:aws:iam::111122223333:role/AdminRole","relation":"assumes"},
                {"from":"arn:aws:iam::111122223333:role/AdminRole","to":"s3://pii-demo","relation":"can-access"}
              ]
            }
            """;

    private void ingestFixture() throws Exception {
        mvc.perform(post("/api/v1/inventory/ingest")
                        .header("X-API-Key", "test-key")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(FIXTURE))
                .andExpect(status().isOk());
    }

    @Test
    void accessSummaryIsAvailableEvenWithoutInventory() throws Exception {
        mvc.perform(get("/api/v1/cnapp/access/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals").exists())
                .andExpect(jsonPath("$.nhi").exists())
                .andExpect(jsonPath("$.adminEquivalent").exists())
                .andExpect(jsonPath("$.accessEdges").exists())
                .andExpect(jsonPath("$.cue").exists());
    }

    @Test
    void accessSummaryReflectsIngestedIdentityAndDataEdges() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/access/summary").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.accessEdges").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));
    }

    @Test
    void whoCanFindsPrincipalReachingIngestedBucket() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/access/who-can").header("X-API-Key", "test-key")
                        .param("resource", "pii-demo").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals").isArray())
                .andExpect(jsonPath("$.principals[?(@.principal=='AdminRole')]").exists());
    }

    @Test
    void accessPathsFindsForwardPathFromComputeToBucket() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/access/paths").header("X-API-Key", "test-key")
                        .param("from", "i-pub-web").param("to", "pii-demo").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.paths").isArray())
                .andExpect(jsonPath("$.count").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));
    }

    @Test
    void nhiListsAdminRoleAsNonHumanIdentity() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/ciem/nhi").header("X-API-Key", "test-key").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals[?(@.principal=='AdminRole')]").exists());
    }

    @Test
    void nhiGovernanceAndOpenChallengesAreAvailable() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/ciem/nhi/governance").header("X-API-Key", "test-key")
                        .param("limit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals").isArray())
                .andExpect(jsonPath("$.ownerless").exists())
                .andExpect(jsonPath("$.cue").exists());
        mvc.perform(get("/api/v1/cnapp/ciem/nhi/challenges").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.challenges").isArray())
                .andExpect(jsonPath("$.openCount").exists())
                .andExpect(jsonPath("$.challenges[?(@.id=='OWNERSHIP_GAP')]").exists());
    }

    @Test
    void ciemQueryIsAvailable() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/ciem/query").header("X-API-Key", "test-key")
                        .param("adminOnly", "true").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.entitlements").isArray());
    }

    @Test
    void trustsIsAvailable() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/ciem/trusts").header("X-API-Key", "test-key").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.trusts").isArray());
    }

    @Test
    void dspmAccessFindsPrincipalsForIngestedBucket() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/dspm/access").header("X-API-Key", "test-key")
                        .param("assetId", "pii-demo").param("limit", "10"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.principals[?(@.principal=='AdminRole')]").exists());
    }

    @Test
    void accessIssuesSurfacesAdminNhiPublicDataCue() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/access/issues").header("X-API-Key", "test-key").param("limit", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issues").isArray())
                .andExpect(jsonPath("$.issues[?(@.type=='ACCESS_PATH')]").exists());
    }

    @Test
    void cnappIssuesQueueMergesAccessPathCues() throws Exception {
        ingestFixture();
        mvc.perform(get("/api/v1/cnapp/issues").header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issues[?(@.category=='ACCESS_PATH')]").exists());
    }
}
