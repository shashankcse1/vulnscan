package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 661 (E7082–E7092). */
@Component
public class EnhancementBatchPhase661Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase661Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(661, 7082, 7092, 1218,
                List.of("E7082", "E7083", "E7084", "E7085", "E7086", "E7087", "E7088", "E7089", "E7090", "E7091", "E7092"));
    }
}
