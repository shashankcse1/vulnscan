package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 713 (E7654–E7664). */
@Component
public class EnhancementBatchPhase713Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase713Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(713, 7654, 7664, 1270,
                List.of("E7654", "E7655", "E7656", "E7657", "E7658", "E7659", "E7660", "E7661", "E7662", "E7663", "E7664"));
    }
}
