package com.vulnscan.engine.config;

import com.vulnscan.engine.security.SecurityProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.annotation.EnableScheduling;

@Configuration
@EnableAsync
@EnableScheduling
@EnableConfigurationProperties({VulnScanProperties.class, SecurityProperties.class})
public class EngineConfiguration {
}
