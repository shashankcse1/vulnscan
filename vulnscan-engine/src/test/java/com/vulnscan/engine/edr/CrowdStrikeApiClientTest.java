package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.spy;

class CrowdStrikeApiClientTest {

    private final ObjectMapper mapper = new ObjectMapper();
    private final CrowdStrikeApiClient.Config cfg =
            new CrowdStrikeApiClient.Config("https://api.example.com", "cid", "secret");

    @Test
    void configConfiguredRequiresBothCredentials() {
        assertFalse(new CrowdStrikeApiClient.Config("https://x", "", "s").configured());
        assertFalse(new CrowdStrikeApiClient.Config("https://x", "id", "").configured());
        assertFalse(new CrowdStrikeApiClient.Config("https://x", null, "s").configured());
        assertTrue(cfg.configured());
    }

    @Test
    void queryAllIdsStopsOnNullOrEmptyPage() throws Exception {
        CrowdStrikeApiClient client = spy(new CrowdStrikeApiClient());
        doReturn(null).when(client).get(eq(cfg), any());
        assertTrue(client.queryAllIds(cfg, "/devices/queries/devices/v1", 50, 100).isEmpty());

        doReturn(mapper.readTree("{\"resources\":[]}")).when(client).get(eq(cfg), any());
        assertTrue(client.queryAllIds(cfg, "/devices/queries/devices/v1", 50, 100).isEmpty());
    }

    @Test
    void queryAllIdsFollowsAfterCursorAndRespectsMaxIds() throws Exception {
        CrowdStrikeApiClient client = spy(new CrowdStrikeApiClient());
        AtomicInteger calls = new AtomicInteger();
        doAnswer(inv -> {
            int n = calls.incrementAndGet();
            if (n == 1) {
                return mapper.readTree("""
                        {"resources":["a","b"],"meta":{"pagination":{"after":"cursor-1","total":5}}}
                        """);
            }
            if (n == 2) {
                String path = inv.getArgument(1);
                assertTrue(path.contains("after=cursor-1"), path);
                return mapper.readTree("""
                        {"resources":["c","d","e"],"meta":{"pagination":{"total":5}}}
                        """);
            }
            return mapper.readTree("{\"resources\":[]}");
        }).when(client).get(eq(cfg), any());

        List<String> ids = client.queryAllIds(cfg, "/devices/queries/devices/v1", 2, 4);
        assertEquals(List.of("a", "b", "c", "d"), ids);
        assertEquals(2, calls.get());
    }

    @Test
    void entitiesByIdsEmptyOrNullPostYieldsEmpty() throws Exception {
        CrowdStrikeApiClient client = spy(new CrowdStrikeApiClient());
        doReturn(null).when(client).post(eq(cfg), eq("/entities-null"), any());
        assertTrue(client.entitiesByIds(cfg, "/entities", List.of(), 10).isEmpty());
        assertTrue(client.entitiesByIds(cfg, "/entities", null, 10).isEmpty());
        assertTrue(client.entitiesByIds(cfg, "/entities-null", List.of("x"), 10).isEmpty());
    }

    @Test
    void entitiesByIdsSplitsBatches() throws Exception {
        CrowdStrikeApiClient client = spy(new CrowdStrikeApiClient());
        AtomicInteger posts = new AtomicInteger();
        doAnswer(inv -> {
            posts.incrementAndGet();
            String body = inv.getArgument(2);
            JsonNode ids = mapper.readTree(body).path("ids");
            return mapper.readTree("{\"resources\":[{\"id\":\"" + ids.get(0).asText() + "\"}]}");
        }).when(client).post(eq(cfg), eq("/batch"), any());

        List<JsonNode> out = client.entitiesByIds(cfg, "/batch", List.of("a", "b", "c"), 1);
        assertEquals(3, posts.get());
        assertEquals(3, out.size());
    }

    @Test
    void statusReflectsConfiguration() {
        CrowdStrikeApiClient client = new CrowdStrikeApiClient();
        Map<String, Object> status = client.status();
        assertTrue(status.containsKey("configured"));
        assertTrue(status.containsKey("baseUrl"));
        assertTrue(status.containsKey("tokenCached"));
    }

    @Test
    void queryPathWithExistingQueryUsesAmpersand() throws Exception {
        CrowdStrikeApiClient client = spy(new CrowdStrikeApiClient());
        doReturn(mapper.readTree("{\"resources\":[\"z\"],\"meta\":{\"pagination\":{\"total\":1}}}"))
                .when(client).get(eq(cfg), contains("filter=online"));
        List<String> ids = client.queryAllIds(cfg, "/devices/queries/devices/v1?filter=online", 10, 10);
        assertEquals(List.of("z"), ids);
    }
}
