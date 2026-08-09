package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 158 (E1584–E1594). */
@Component
public class EnhancementBatchPhase158Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase158Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(158, 1584, 1594, 689,
                List.of("E1584", "E1585", "E1586", "E1587", "E1588", "E1589", "E1590", "E1591", "E1592", "E1593", "E1594"));
    }
}
