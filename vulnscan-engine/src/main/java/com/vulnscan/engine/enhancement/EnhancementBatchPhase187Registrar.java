package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 187 (E1903–E1913). */
@Component
public class EnhancementBatchPhase187Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase187Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(187, 1903, 1913, 718,
                List.of("E1903", "E1904", "E1905", "E1906", "E1907", "E1908", "E1909", "E1910", "E1911", "E1912", "E1913"));
    }
}
