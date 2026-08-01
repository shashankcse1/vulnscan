package com.vulnscan.cli;

import com.vulnscan.engine.config.EngineConfiguration;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.domain.EntityScan;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

@SpringBootApplication(scanBasePackages = {
        "com.vulnscan.cli",
        "com.vulnscan.engine",
        "com.vulnscan.core"
})
@EntityScan(basePackages = "com.vulnscan.core.entity")
@EnableJpaRepositories(basePackages = "com.vulnscan.core.repository")
@Import(EngineConfiguration.class)
public class VulnScanCliApplication {

    public static void main(String[] args) {
        SpringApplication.run(VulnScanCliApplication.class, args);
    }
}
