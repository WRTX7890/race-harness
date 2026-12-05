//
//  RaceHarnessBoot.swift — интеграция стенда гонки в iOS-приложение.
//
//  Подключение:
//   1. Добавьте race_harness.c и race_harness.h в таргет приложения.
//   2. В bridging header приложения добавьте: #include "race_harness.h"
//      (создайте "<App>-Bridging-Header.h", если его нет: TARGETS →
//       Build Settings → Objective-C Bridging Header).
//   3. Добавьте этот файл в таргет.
//   4. Приложение НЕ должно быть в sandbox (у вас уже есть рабочая сборка,
//      в которой IOServiceOpen по IOSurfaceRoot проходит — требования те же).
//
//  После паники устройство перезагружается: приложение запускаем снова,
//  «Продолжить» продолжает sweep с персистенного состояния (race_state.txt),
//  лог-хвост показывает, на какой итерации/задержке поймали.
//

import SwiftUI

// MARK: - Контроллер стенда

@MainActor
final class RaceHarnessController: ObservableObject {
    @Published var running = false
    @Published var statusText = "готов"
    @Published var logTail: [String] = []

    private var worker: Thread?
    private var logTimer: Timer?

    private var documentsDir: String {
        NSSearchPathForDirectoriesInDomains(.documentDirectory, .userDomainMask, true)[0]
    }

    func start(phase: String, iters: Int, delayMin: Int, delayMax: Int, delayStep: Int,
               holdMs: Int, storm: Int, probe: Bool) {
        guard !running else { return }
        running = true
        statusText = probe ? "калибровка селекторов…" : "гонка запущена"

        let cfg = RaceConfig(phase: phase, iters: iters,
                             delayMin: delayMin, delayMax: delayMax, delayStep: delayStep,
                             holdMs: holdMs, storm: storm, probe: probe)

        let thread = Thread { [weak self] in
            guard let self else { return }
            let dir = self.documentsDir
            rh_init(dir)
            defer {
                rh_deinit()
                Task { @MainActor in
                    self.running = false
                    self.statusText = "остановлено"
                }
            }
            if cfg.probe {
                rh_probe_selectors()
            } else {
                var c = rh_cfg_t()
                c.phase = cfg.rhPhase
                c.iters = UInt64(cfg.iters)
                c.delay_min_us = UInt64(cfg.delayMin)
                c.delay_max_us = UInt64(cfg.delayMax)
                c.delay_step_us = UInt64(cfg.delayStep)
                c.hold_ms = Int32(cfg.holdMs)
                c.storm_threads = Int32(cfg.storm)
                c.storm_ms = 300
                rh_run(&c)
            }
        }
        thread.name = "race-worker"
        thread.start()
        worker = thread
        startLogPolling()
    }

    func stop() {
        rh_stop()
        statusText = "останавливаю…"
    }

    func resetState() {
        rh_init(documentsDir)
        rh_reset_state()
        rh_deinit()
        statusText = "состояние сброшено"
        refreshLogTail()
    }

    // MARK: лог

    private func startLogPolling() {
        logTimer?.invalidate()
        logTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in
            self?.refreshStatus()
        }
    }

    private func refreshStatus() {
        refreshLogTail()
        if running, let last = logTail.last {
            statusText = "iter \(rh_current_iter()): \(last.prefix(90))"
        }
    }

    private func refreshLogTail() {
        let path = (documentsDir as NSString).appendingPathComponent("race_log.txt")
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return }
        let lines = text.split(separator: "\n")
        logTail = Array(lines.suffix(24).map(String.init))
        if !running {
            logTimer?.invalidate()
            logTimer = nil
        }
    }
}

// MARK: - параметры прогона

struct RaceConfig {
    let phase: String
    let iters: Int
    let delayMin: Int, delayMax: Int, delayStep: Int
    let holdMs: Int
    let storm: Int
    let probe: Bool

    var rhPhase: rh_phase_t {
        switch phase {
        case "inflight":   return RH_PHASE_INFLIGHT
        case "postclose":  return RH_PHASE_POSTCLOSE
        default:           return RH_PHASE_BOTH
        }
    }
}

// MARK: - UI

struct RaceHarnessView: View {
    @StateObject private var ctl = RaceHarnessController()
    @State private var phase = "both"
    @State private var iters = 500
    @State private var delayMin = 0
    @State private var delayMax = 2000
    @State private var delayStep = 50
    @State private var holdMs = 50
    @State private var storm = 2
    @State private var probe = false

    var body: some View {
        NavigationView {
            Form {
                Section("Сценарий") {
                    Picker("фаза", selection: $phase) {
                        Text("both (P1+P2)").tag("both")
                        Text("inflight (P1)").tag("inflight")
                        Text("postclose (P2)").tag("postclose")
                    }
                    Stepper("итераций: \(iters)", value: $iters, in: 10...100_000, step: 10)
                    Stepper("задержка от \(delayMin) мкс", value: $delayMin, in: 0...10_000, step: 10)
                    Stepper("задержка до \(delayMax) мкс", value: $delayMax, in: 0...100_000, step: 50)
                    Stepper("шаг \(delayStep) мкс", value: $delayStep, in: 0...5_000, step: 10)
                    Stepper("hold wake port: \(holdMs) мс", value: $holdMs, in: 0...5_000, step: 10)
                    Stepper("шторм Lock/Unlock: \(storm) потока", value: $storm, in: 0...8)
                    Toggle("только калибровка (--probe)", isOn: $probe)
                }
                Section {
                    Button(ctl.running ? "Стоп" : "Старт") {
                        if ctl.running { ctl.stop() }
                        else {
                            ctl.start(phase: phase, iters: iters, delayMin: delayMin,
                                      delayMax: delayMax, delayStep: delayStep,
                                      holdMs: holdMs, storm: storm, probe: probe)
                        }
                    }
                    .foregroundColor(ctl.running ? .red : .green)
                    Button("Сбросить состояние (новый sweep)") { ctl.resetState() }
                } footer: {
                    Text("После паники устройство само перезагрузится: запустите приложение "
                       + "и нажмите Старт — прогон продолжится с сохранённой итерации.")
                        .font(.footnote)
                }
                Section("Статус") {
                    Text(ctl.statusText).font(.footnote.monospaced())
                }
                Section("Лог (race_log.txt)") {
                    ForEach(ctl.logTail.reversed(), id: \.self) { line in
                        Text(line).font(.system(size: 10, design: .monospaced))
                            .lineLimit(1).truncationMode(.head)
                    }
                }
            }
            .navigationTitle("IOSurface race")
        }
    }
}
