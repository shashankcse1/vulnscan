package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 538 (E5729–E5739). */
@Component
public class EnhancementBatchPhase538Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase538Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(538, 5729, 5739, 1095,
                List.of("E5729", "E5730", "E5731", "E5732", "E5733", "E5734", "E5735", "E5736", "E5737", "E5738", "E5739"));
    }
}
