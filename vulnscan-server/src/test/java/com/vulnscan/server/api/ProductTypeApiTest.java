package com.vulnscan.server.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.server.VulnScanServerApplication;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = VulnScanServerApplication.class)
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "spring.datasource.url=jdbc:h2:mem:pt84;DB_CLOSE_DELAY=-1",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "vulnscan.air-gap=true",
        "vulnscan.security.api-key=test-key",
        "vulnscan.security.force-secret-redaction=true"
})
class ProductTypeApiTest {

    @Autowired MockMvc mvc;
    @Autowired ApplicationRepository applicationRepository;
    @Autowired RemediationCampaignRepository campaignRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void seedBindTreeHierarchyAndSummary() throws Exception {
        ApplicationEntity app1 = newApp("payments-api");
        ApplicationEntity app2 = newApp("storefront");
        engagementFor(app1, "Q3 pentest");

        mvc.perform(post("/api/v1/product-types/seed")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"dryRun\":false,\"bindExisting\":true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.created").value(greaterThanOrEqualTo(3)));

        mvc.perform(get("/api/v1/product-types")
                        .header("X-API-Key", "test-key")
                        .param("q", "Business"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        MvcResult listed = mvc.perform(get("/api/v1/product-types")
                        .header("X-API-Key", "test-key")
                        .param("limit", "10"))
                .andExpect(status().isOk())
                .andReturn();
        String typeId = mapper.readTree(listed.getResponse().getContentAsString())
                .path("items").path(0).path("id").asText();

        // re-bind explicitly
        mvc.perform(post("/api/v1/product-types/" + typeId + "/bind-products")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationIds\":[\"" + app1.getId() + "\",\"" + app2.getId() + "\"]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.bound").value(2));

        mvc.perform(get("/api/v1/product-types/" + typeId + "/tree")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.productCount").value(greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.engagementCount").value(greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.products[0].engagements").isArray());

        mvc.perform(put("/api/v1/product-types/" + typeId)
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"description\":\"Updated critical systems\",\"criticality\":1}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.criticality").value(1));

        mvc.perform(get("/api/v1/product-types/hierarchy")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.count").value(greaterThanOrEqualTo(1)));

        mvc.perform(post("/api/v1/product-types/" + typeId + "/unbind-product")
                        .header("X-API-Key", "test-key")
                        .contentType("application/json")
                        .content("{\"applicationId\":\"" + app2.getId() + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.unbound").value(true));

        mvc.perform(get("/api/v1/product-types/summary")
                        .header("X-API-Key", "test-key"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.productTypes").value(greaterThanOrEqualTo(3)))
                .andExpect(jsonPath("$.productsBound").value(greaterThanOrEqualTo(1)));
    }

    private ApplicationEntity newApp(String name) {
        ApplicationEntity a = new ApplicationEntity();
        a.setId(UUID.randomUUID());
        a.setName(name);
        a.setVersion("1.0.0");
        a.setCriticality(2);
        a.setCreatedAt(Instant.now());
        a.setOwners("wave84");
        return applicationRepository.save(a);
    }

    private void engagementFor(ApplicationEntity app, String title) {
        RemediationCampaignEntity e = new RemediationCampaignEntity();
        e.setId(UUID.randomUUID());
        e.setApplicationId(app.getId());
        e.setCampaignKey("eng-" + UUID.randomUUID().toString().substring(0, 8));
        e.setTitle(title);
        e.setStatus("OPEN");
        e.setPlaybookHint("engagement");
        e.setFindingIdsJson("[]");
        e.setFindingCount(0);
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        campaignRepository.save(e);
    }
}
