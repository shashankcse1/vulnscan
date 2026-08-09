package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 198 (E2012–E2022). */
@Component
public class EnhancementBatchPhase198Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase198Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(198, 2012, 2022, 742,
                List.of("E2012", "E2013", "E2014", "E2015", "E2016", "E2017", "E2018", "E2019", "E2020", "E2021", "E2022"));
    }
}
