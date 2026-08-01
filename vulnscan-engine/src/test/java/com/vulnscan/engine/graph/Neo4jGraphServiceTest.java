package com.vulnscan.engine.graph;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Neo4jGraphServiceTest {

    @Test
    void readOnlyCypherAllowed() {
        assertDoesNotThrow(() -> Neo4jGraphService.assertReadOnly(
                "MATCH (n:VsAsset) WHERE n.public = true RETURN n LIMIT 10"));
        assertDoesNotThrow(() -> Neo4jGraphService.assertReadOnly(
                "OPTIONAL MATCH (a)-[r:RELATED]->(b) RETURN a,r,b"));
    }

    @Test
    void writeCypherRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> Neo4jGraphService.assertReadOnly("MATCH (n) DELETE n"));
        assertThrows(IllegalArgumentException.class,
                () -> Neo4jGraphService.assertReadOnly("CREATE (n:VsAsset {id:'x'}) RETURN n"));
        assertThrows(IllegalArgumentException.class,
                () -> Neo4jGraphService.assertReadOnly("MATCH (n) SET n.x = 1 RETURN n"));
    }
}
