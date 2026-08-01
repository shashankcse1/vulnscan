package com.vulnscan.server;

import com.vulnscan.engine.config.EngineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.boot.autoconfigure.neo4j.Neo4jAutoConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication(
        scanBasePackages = {
                "com.vulnscan.server",
                "com.vulnscan.engine",
                "com.vulnscan.core"
        },
        // Wave 35 — optional Neo4j is driven by Neo4jGraphService, not Spring Data Neo4j
        exclude = {Neo4jAutoConfiguration.class}
)
@EntityScan(basePackages = "com.vulnscan.core.entity")
@EnableJpaRepositories(basePackages = "com.vulnscan.core.repository")
@Import(EngineConfiguration.class)
public class VulnScanServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnScanServerApplication.class, args);
    }
}
