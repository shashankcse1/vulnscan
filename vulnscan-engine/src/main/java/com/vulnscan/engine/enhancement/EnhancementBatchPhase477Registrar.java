package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 477 (E5058–E5068). */
@Component
public class EnhancementBatchPhase477Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase477Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(477, 5058, 5068, 1034,
                List.of("E5058", "E5059", "E5060", "E5061", "E5062", "E5063", "E5064", "E5065", "E5066", "E5067", "E5068"));
    }
}
