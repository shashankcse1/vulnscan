package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 389 (E4090–E4100). */
@Component
public class EnhancementBatchPhase389Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase389Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(389, 4090, 4100, 946,
                List.of("E4090", "E4091", "E4092", "E4093", "E4094", "E4095", "E4096", "E4097", "E4098", "E4099", "E4100"));
    }
}
