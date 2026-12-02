"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __exportStar = (this && this.__exportStar) || function(m, exports) {
    for (var p in m) if (p !== "default" && !Object.prototype.hasOwnProperty.call(exports, p)) __createBinding(exports, m, p);
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.runGate = exports.evaluateGate = exports.writeHardened = exports.buildHardened = exports.renderText = exports.renderJson = exports.buildReport = exports.score = exports.scan = void 0;
__exportStar(require("./types"), exports);
var scanner_1 = require("./scanner");
Object.defineProperty(exports, "scan", { enumerable: true, get: function () { return scanner_1.scan; } });
var reporter_1 = require("./reporter");
Object.defineProperty(exports, "score", { enumerable: true, get: function () { return reporter_1.score; } });
Object.defineProperty(exports, "buildReport", { enumerable: true, get: function () { return reporter_1.buildReport; } });
Object.defineProperty(exports, "renderJson", { enumerable: true, get: function () { return reporter_1.renderJson; } });
Object.defineProperty(exports, "renderText", { enumerable: true, get: function () { return reporter_1.renderText; } });
var fix_1 = require("./fix");
Object.defineProperty(exports, "buildHardened", { enumerable: true, get: function () { return fix_1.buildHardened; } });
Object.defineProperty(exports, "writeHardened", { enumerable: true, get: function () { return fix_1.writeHardened; } });
var gate_1 = require("./gate");
Object.defineProperty(exports, "evaluateGate", { enumerable: true, get: function () { return gate_1.evaluateGate; } });
Object.defineProperty(exports, "runGate", { enumerable: true, get: function () { return gate_1.runGate; } });
