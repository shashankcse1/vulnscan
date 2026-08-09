package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 110 (E1056–E1066). */
@Component
public class EnhancementBatchPhase110Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase110Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(110, 1056, 1066, 641,
                List.of("E1056", "E1057", "E1058", "E1059", "E1060", "E1061", "E1062", "E1063", "E1064", "E1065", "E1066"));
    }
}
