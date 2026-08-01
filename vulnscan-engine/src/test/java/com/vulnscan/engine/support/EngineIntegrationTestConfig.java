package com.vulnscan.engine.support;

import com.vulnscan.engine.config.EngineConfiguration;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.scheduling.annotation.EnableAsync;

@SpringBootApplication(scanBasePackages = {
        "com.vulnscan.engine",
        "com.vulnscan.core"
})
@EntityScan(basePackages = "com.vulnscan.core.entity")
@EnableJpaRepositories(basePackages = "com.vulnscan.core.repository")
@Import(EngineConfiguration.class)
@EnableAsync
public class EngineIntegrationTestConfig {
}
