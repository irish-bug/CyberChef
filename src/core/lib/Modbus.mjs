/**
 * Modbus protocol resources and PDU decoding.
 *
 * Field layouts follow the MODBUS Application Protocol Specification V1.1b3
 * and the MODBUS Messaging on TCP/IP Implementation Guide V1.0b.
 *
 * The PDU decoder is independent of the framing (TCP, RTU, ASCII) so that
 * further Modbus operations can share it.
 *
 * @author irish-bug []
 * @copyright Crown Copyright 2026
 * @license Apache-2.0
 */

/**
 * Public function codes (Application Protocol Specification, section 5.1)
 */
export const FUNCTION_CODES = {
    0x01: "Read Coils",
    0x02: "Read Discrete Inputs",
    0x03: "Read Holding Registers",
    0x04: "Read Input Registers",
    0x05: "Write Single Coil",
    0x06: "Write Single Register",
    0x07: "Read Exception Status",
    0x08: "Diagnostics",
    0x0B: "Get Comm Event Counter",
    0x0C: "Get Comm Event Log",
    0x0F: "Write Multiple Coils",
    0x10: "Write Multiple Registers",
    0x11: "Report Server ID",
    0x14: "Read File Record",
    0x15: "Write File Record",
    0x16: "Mask Write Register",
    0x17: "Read/Write Multiple Registers",
    0x18: "Read FIFO Queue",
    0x2B: "Encapsulated Interface Transport",
};

/**
 * Reserved function codes (Application Protocol Specification, Annex A)
 */
const RESERVED_FUNCTION_CODES = [9, 10, 13, 14, 41, 42, 90, 91, 125, 126, 127];

/**
 * Exception codes (Application Protocol Specification, section 7)
 */
export const EXCEPTION_CODES = {
    0x01: "Illegal Function",
    0x02: "Illegal Data Address",
    0x03: "Illegal Data Value",
    0x04: "Server Device Failure",
    0x05: "Acknowledge",
    0x06: "Server Device Busy",
    0x08: "Memory Parity Error",
    0x0A: "Gateway Path Unavailable",
    0x0B: "Gateway Target Device Failed to Respond",
};

/**
 * Diagnostics (0x08) sub-function codes (section 6.8.1)
 */
const DIAGNOSTIC_SUBFUNCTIONS = {
    0x00: "Return Query Data",
    0x01: "Restart Communications Option",
    0x02: "Return Diagnostic Register",
    0x03: "Change ASCII Input Delimiter",
    0x04: "Force Listen Only Mode",
    0x0A: "Clear Counters and Diagnostic Register",
    0x0B: "Return Bus Message Count",
    0x0C: "Return Bus Communication Error Count",
    0x0D: "Return Bus Exception Error Count",
    0x0E: "Return Server Message Count",
    0x0F: "Return Server No Response Count",
    0x10: "Return Server NAK Count",
    0x11: "Return Server Busy Count",
    0x12: "Return Bus Character Overrun Count",
    0x14: "Clear Overrun Counter and Flag",
};

/**
 * MODBUS Encapsulated Interface (MEI) types used with function code 0x2B
 */
const MEI_TYPES = {
    0x0D: "CANopen General Reference",
    0x0E: "Read Device Identification",
};

/**
 * Read Device Identification codes (section 6.21)
 */
const READ_DEVICE_ID_CODES = {
    0x01: "basic identification, stream access",
    0x02: "regular identification, stream access",
    0x03: "extended identification, stream access",
    0x04: "one specific object, individual access",
};

/**
 * Read Device Identification conformity levels (section 6.21)
 */
const CONFORMITY_LEVELS = {
    0x01: "basic identification, stream access only",
    0x02: "regular identification, stream access only",
    0x03: "extended identification, stream access only",
    0x81: "basic identification, stream and individual access",
    0x82: "regular identification, stream and individual access",
    0x83: "extended identification, stream and individual access",
};

/**
 * Read Device Identification object IDs (section 6.21)
 */
const DEVICE_ID_OBJECTS = {
    0x00: "VendorName",
    0x01: "ProductCode",
    0x02: "MajorMinorRevision",
    0x03: "VendorUrl",
    0x04: "ProductName",
    0x05: "ModelName",
    0x06: "UserApplicationName",
};

/**
 * The data model entity each data access function code addresses
 */
const ENTITIES = {
    0x01: "Coil",
    0x02: "Discrete Input",
    0x03: "Holding Register",
    0x04: "Input Register",
    0x05: "Coil",
    0x06: "Holding Register",
    0x0F: "Coil",
    0x10: "Holding Register",
    0x16: "Holding Register",
};

/**
 * Formats bytes as space-separated upper-case hex, as Wireshark and most course material show them.
 *
 * @param {Uint8Array|number[]} bytes
 * @returns {string}
 */
export function hexBytes(bytes) {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0").toUpperCase()).join(" ");
}

/**
 * Formats a number as upper-case hex with a 0x prefix.
 *
 * @param {number} value
 * @param {number} digits
 * @returns {string}
 */
export function hexNum(value, digits) {
    return "0x" + value.toString(16).padStart(digits, "0").toUpperCase();
}

/**
 * Returns the name of a function code, including reserved and user-defined ranges.
 *
 * @param {number} fc - function code without the exception bit
 * @returns {string}
 */
export function functionName(fc) {
    if (Object.prototype.hasOwnProperty.call(FUNCTION_CODES, fc)) return FUNCTION_CODES[fc];
    if ((fc >= 65 && fc <= 72) || (fc >= 100 && fc <= 110)) return "User Defined";
    if (RESERVED_FUNCTION_CODES.includes(fc)) return "Reserved";
    return "Unassigned";
}

/**
 * Describes a function code, e.g. "01 (Read Coils)" or "16 / 0x10 (Write Multiple Registers)".
 * The decimal value comes first, as in the specification's function code table.
 *
 * @param {number} fc - function code without the exception bit
 * @returns {string}
 */
function functionLabel(fc) {
    const code = fc <= 9 ? String(fc).padStart(2, "0") : `${fc} / ${hexNum(fc, 2)}`;
    return `${code} (${functionName(fc)})`;
}

/**
 * Pluralises an entity name for a quantity.
 *
 * @param {number} n
 * @param {string} entity
 * @returns {string}
 */
function quantityOf(n, entity) {
    return `${n} ${entity}${n === 1 ? "" : "s"}`;
}

/**
 * Formats a 16-bit register value as decimal and hex.
 *
 * @param {number} v
 * @returns {string}
 */
function registerValue(v) {
    return `${v} (${hexNum(v, 4)})`;
}

/**
 * Formats a byte of packed bits, least significant bit first, as Modbus packs coils and inputs.
 *
 * @param {number} v
 * @returns {string}
 */
function bitsLsbFirst(v) {
    let s = "";
    for (let i = 0; i < 8; i++) s += (v >> i) & 1;
    return s;
}

/**
 * Formats a byte as text if it is printable ASCII, otherwise as hex.
 *
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function asciiOrHex(bytes) {
    if (bytes.length && bytes.every(b => b >= 0x20 && b < 0x7f)) {
        return `"${String.fromCharCode(...bytes)}"`;
    }
    return hexBytes(bytes);
}

/**
 * Thrown internally when a PDU ends before a field it should contain.
 */
class Truncated extends Error {}

/**
 * Reads fields from a PDU and records each one as a row with its absolute offset.
 */
export class FieldReader {

    /**
     * @param {Uint8Array} bytes - the bytes to read
     * @param {number} base - absolute offset of bytes[0] in the original input
     * @param {Object[]} rows - rows are appended to this array
     * @param {string} layer - layer name for the rows
     */
    constructor(bytes, base, rows, layer) {
        this.bytes = bytes;
        this.base = base;
        this.rows = rows;
        this.layer = layer;
        this.pos = 0;
    }

    /**
     * @returns {number} bytes left to read
     */
    get remaining() {
        return this.bytes.length - this.pos;
    }

    /**
     * Reads a field and adds a row describing it.
     *
     * @param {number} len - field length in bytes
     * @param {string} label - field name, used in the default description and in truncation warnings
     * @param {function} [describe] - given (value, bytes), returns the description
     * @returns {number|null} the field as a big-endian integer, or null if it is longer than 4 bytes
     */
    field(len, label, describe) {
        if (len > this.remaining) {
            throw new Truncated(`${label} needs ${len} byte${len === 1 ? "" : "s"} but only ${this.remaining} remain${this.remaining === 1 ? "s" : ""}`);
        }
        const bytes = this.bytes.subarray(this.pos, this.pos + len);
        let value = null;
        if (len <= 4) {
            value = 0;
            for (const b of bytes) value = value * 256 + b;
        }
        const description = describe ? describe(value, bytes) : `${label}: ${value}`;
        this.addRow(this.base + this.pos, hexBytes(bytes), description);
        this.pos += len;
        return value;
    }

    /**
     * Reads everything that is left as one field, if anything is left.
     *
     * @param {string} label
     */
    rest(label) {
        if (this.remaining > 0) {
            this.field(this.remaining, label, (v, b) => `${label}: ${hexBytes(b)}`);
        }
    }

    /**
     * Adds a row.
     *
     * @param {number|string} offset
     * @param {string} hex
     * @param {string} description
     */
    addRow(offset, hex, description) {
        this.rows.push({
            "Layer": this.layer,
            "Offset": offset,
            "Hex Data": hex,
            "Description": description
        });
    }

    /**
     * Adds a row that is a note or warning rather than a field.
     *
     * @param {string} description
     */
    note(description) {
        this.addRow("", "", description);
    }
}

/**
 * Works out whether a PDU is a request or a response from its shape alone.
 * Used when neither the user nor the TCP ports say which it is.
 *
 * @param {number} fc - function code
 * @param {Uint8Array} d - the PDU after the function code
 * @returns {{direction: string|null, ambiguous: boolean}}
 *     direction is null when requests and responses share one layout
 */
export function guessDirection(fc, d) {
    const n = d.length;
    switch (fc) {
        case 0x01: case 0x02: case 0x03: case 0x04: {
            // Request: address (2) + quantity (2). Response: byte count (1) + data.
            const fitsResponse = n >= 1 && d[0] === n - 1;
            if (n === 4) return {direction: "Request", ambiguous: fitsResponse};
            return {direction: fitsResponse ? "Response" : "Request", ambiguous: !fitsResponse};
        }
        case 0x0F: case 0x10:
            // The response echoes only address and quantity.
            return {direction: n === 4 ? "Response" : "Request", ambiguous: false};
        case 0x07: case 0x0B: case 0x0C: case 0x11:
            // These requests are the function code alone.
            return {direction: n === 0 ? "Request" : "Response", ambiguous: false};
        case 0x14:
            // Request sub-requests start with reference type 6 and are 7 bytes each.
            if (n >= 2 && d[1] === 6 && (n - 1) % 7 === 0) return {direction: "Request", ambiguous: false};
            return {direction: "Response", ambiguous: false};
        case 0x17:
            // Request: 4 x 2-byte fields, then a write byte count that matches what follows.
            if (n >= 9 && d[8] === n - 9) return {direction: "Request", ambiguous: false};
            return {direction: "Response", ambiguous: !(n >= 1 && d[0] === n - 1)};
        case 0x18:
            return {direction: n === 2 ? "Request" : "Response", ambiguous: false};
        case 0x2B:
            if (n >= 1 && d[0] === 0x0E) return {direction: n === 3 ? "Request" : "Response", ambiguous: false};
            return {direction: null, ambiguous: false};
        default:
            // 0x05, 0x06, 0x08, 0x15 and 0x16 echo the request; others are unknown.
            return {direction: null, ambiguous: false};
    }
}

/**
 * Decodes a Modbus PDU (function code and data) into rows.
 *
 * @param {Uint8Array} pdu
 * @param {number} base - absolute offset of the PDU in the original input
 * @param {Object[]} rows - rows are appended to this array
 * @param {string} directionArg - "Auto", "Request" or "Response"
 * @param {string|null} portDirection - direction known from the TCP ports, if any
 */
export function decodePdu(pdu, base, rows, directionArg, portDirection) {
    if (pdu.length === 0) {
        new FieldReader(pdu, base, rows, "Modbus PDU").note("Warning: the PDU is empty; it should hold at least a function code");
        return;
    }

    const fc = pdu[0];
    const isException = (fc & 0x80) !== 0;
    const baseFc = fc & 0x7f;

    let direction, note = null;
    if (isException) {
        direction = "Exception Response";
    } else if (directionArg !== "Auto") {
        direction = directionArg;
    } else if (portDirection) {
        direction = portDirection;
    } else {
        const guess = guessDirection(fc, pdu.subarray(1));
        direction = guess.direction;
        if (guess.ambiguous) {
            note = `Note: could not tell from its length whether this PDU is a request or a response; decoded as a ${guess.direction.toLowerCase()}. Set Direction to override.`;
        }
    }

    const r = new FieldReader(pdu, base, rows, direction ? `Modbus PDU (${direction})` : "Modbus PDU");

    try {
        if (isException) {
            r.field(1, "Function Code", () => `Function Code: ${hexNum(fc, 2)} (Exception response to ${functionLabel(baseFc).replace(" (", " ").replace(/\)$/, "")})`);
            r.field(1, "Exception Code", v =>
                `Exception Code: ${String(v).padStart(2, "0")} (${EXCEPTION_CODES[v] || "Unknown"})`);
        } else {
            r.field(1, "Function Code", () => `Function Code: ${functionLabel(fc)}`);
            if (note) r.note(note);
            decodeData(r, fc, direction === "Response" ? "Response" : (direction === "Request" ? "Request" : null));
        }
        if (r.remaining > 0) {
            r.rest("Warning: unexpected extra data");
        }
    } catch (err) {
        if (!(err instanceof Truncated)) throw err;
        r.note(`Warning: the PDU ends early: ${err.message}`);
    }
}

/**
 * Decodes the data part of a PDU, after the function code.
 *
 * @param {FieldReader} r - positioned after the function code
 * @param {number} fc
 * @param {string|null} dir - "Request", "Response" or null when both share a layout
 */
function decodeData(r, fc, dir) {
    const entity = ENTITIES[fc];
    const address = label => r.field(2, label, v => `${label}: ${entity} ${v}`);
    const quantity = label => r.field(2, label, v => `${label}: ${quantityOf(v, entity)}`);
    const byteCount = (label="Byte Count") => r.field(1, label);
    const packedBits = (count, label) => {
        for (let i = 0; i < count; i++) {
            r.field(1, label, v => `${label} +${i * 8} to +${i * 8 + 7} (LSB first): ${bitsLsbFirst(v)}`);
        }
    };
    const registers = (count, label) => {
        for (let i = 0; i < count; i++) {
            r.field(2, label, v => `${label} +${i}: ${registerValue(v)}`);
        }
    };

    switch (fc) {
        case 0x01: case 0x02:
            if (dir === "Response") {
                packedBits(byteCount(), `${entity} Status`);
            } else {
                address("Starting Address");
                quantity("Quantity");
            }
            break;

        case 0x03: case 0x04:
            if (dir === "Response") {
                const count = byteCount();
                if (count % 2) r.note("Warning: Byte Count should be even (2 bytes per register)");
                registers(Math.floor(count / 2), entity);
            } else {
                address("Starting Address");
                quantity("Quantity");
            }
            break;

        case 0x05:
            address("Output Address");
            r.field(2, "Output Value", v => {
                if (v === 0xFF00) return "Output Value: ON (0xFF00)";
                if (v === 0x0000) return "Output Value: OFF (0x0000)";
                return `Output Value: ${hexNum(v, 4)} (invalid, must be 0xFF00 for ON or 0x0000 for OFF)`;
            });
            break;

        case 0x06:
            address("Register Address");
            r.field(2, "Register Value", v => `Register Value: ${registerValue(v)}`);
            break;

        case 0x07:
            if (dir === "Response") {
                r.field(1, "Output Data", v => `Exception Status Outputs (LSB first): ${bitsLsbFirst(v)}`);
            }
            break;

        case 0x08:
            r.field(2, "Sub-function", v =>
                `Sub-function: ${String(v).padStart(2, "0")} (${DIAGNOSTIC_SUBFUNCTIONS[v] || "Reserved"})`);
            r.rest("Data");
            break;

        case 0x0B:
            if (dir === "Response") {
                r.field(2, "Status", v => `Status: ${hexNum(v, 4)}${v === 0xFFFF ? " (busy)" : (v === 0 ? " (ready)" : "")}`);
                r.field(2, "Event Count");
            }
            break;

        case 0x0C:
            if (dir === "Response") {
                const count = byteCount();
                r.field(2, "Status", v => `Status: ${hexNum(v, 4)}${v === 0xFFFF ? " (busy)" : (v === 0 ? " (ready)" : "")}`);
                r.field(2, "Event Count");
                r.field(2, "Message Count");
                if (count > 6) r.field(count - 6, "Events", (v, b) => `Events (newest first): ${hexBytes(b)}`);
            }
            break;

        case 0x0F:
            address("Starting Address");
            quantity("Quantity of Outputs");
            if (dir !== "Response") packedBits(byteCount(), "Output Values");
            break;

        case 0x10:
            address("Starting Address");
            quantity("Quantity of Registers");
            if (dir !== "Response") {
                const count = byteCount();
                if (count % 2) r.note("Warning: Byte Count should be even (2 bytes per register)");
                registers(Math.floor(count / 2), "Register Value");
            }
            break;

        case 0x11:
            if (dir === "Response") {
                const count = byteCount();
                r.field(count, "Server ID", (v, b) =>
                    `Server ID, Run Indicator Status and Additional Data (device specific): ${hexBytes(b)}`);
            }
            break;

        case 0x14:
            if (dir === "Response") {
                let left = byteCount("Response Data Length");
                for (let i = 1; left > 0; i++) {
                    const len = r.field(1, "File Response Length", v => `Sub-response ${i}, File Response Length: ${v}`);
                    r.field(1, "Reference Type", v => `Sub-response ${i}, Reference Type: ${v}${v === 6 ? "" : " (should be 6)"}`);
                    if (len > 1) {
                        r.field(len - 1, "Record Data", (v, b) => `Sub-response ${i}, Record Data: ${hexBytes(b)}`);
                    }
                    left -= len + 1;
                }
            } else {
                let left = byteCount();
                for (let i = 1; left > 0; i++) {
                    fileRecordHeader(r, i, "Sub-request");
                    left -= 7;
                }
            }
            break;

        case 0x15: {
            // The response echoes the request.
            let left = byteCount("Data Length");
            for (let i = 1; left > 0; i++) {
                const len = fileRecordHeader(r, i, "Sub-request");
                if (len > 0) {
                    r.field(len * 2, "Record Data", (v, b) => `Sub-request ${i}, Record Data: ${hexBytes(b)}`);
                }
                left -= 7 + len * 2;
            }
            break;
        }

        case 0x16:
            address("Reference Address");
            r.field(2, "And_Mask", v => `And_Mask: ${hexNum(v, 4)}`);
            r.field(2, "Or_Mask", v => `Or_Mask: ${hexNum(v, 4)}`);
            break;

        case 0x17:
            if (dir === "Response") {
                const count = byteCount();
                registers(Math.floor(count / 2), "Read Register Value");
            } else {
                r.field(2, "Read Starting Address", v => `Read Starting Address: Holding Register ${v}`);
                r.field(2, "Quantity to Read", v => `Quantity to Read: ${quantityOf(v, "Holding Register")}`);
                r.field(2, "Write Starting Address", v => `Write Starting Address: Holding Register ${v}`);
                r.field(2, "Quantity to Write", v => `Quantity to Write: ${quantityOf(v, "Holding Register")}`);
                const count = byteCount("Write Byte Count");
                registers(Math.floor(count / 2), "Write Register Value");
            }
            break;

        case 0x18:
            if (dir === "Response") {
                r.field(2, "Byte Count");
                const count = r.field(2, "FIFO Count", v => `FIFO Count: ${v}${v > 31 ? " (more than the maximum of 31)" : ""}`);
                registers(count, "FIFO Value Register");
            } else {
                r.field(2, "FIFO Pointer Address", v => `FIFO Pointer Address: Holding Register ${v}`);
            }
            break;

        case 0x2B: {
            const mei = r.field(1, "MEI Type", v =>
                `MEI Type: ${v} / ${hexNum(v, 2)} (${MEI_TYPES[v] || "Reserved"})`);
            if (mei === 0x0E) {
                readDeviceId(r, dir);
            } else {
                r.rest("Data");
            }
            break;
        }

        default:
            r.rest("Data");
    }
}

/**
 * Decodes the 7-byte header of a Read/Write File Record sub-request.
 *
 * @param {FieldReader} r
 * @param {number} i - sub-request number
 * @param {string} name
 * @returns {number} the record length in registers
 */
function fileRecordHeader(r, i, name) {
    r.field(1, "Reference Type", v => `${name} ${i}, Reference Type: ${v}${v === 6 ? "" : " (should be 6)"}`);
    r.field(2, "File Number", v => `${name} ${i}, File Number: ${v}`);
    r.field(2, "Record Number", v => `${name} ${i}, Record Number: ${v}`);
    return r.field(2, "Record Length", v => `${name} ${i}, Record Length: ${quantityOf(v, "register")}`);
}

/**
 * Decodes a Read Device Identification (0x2B / 0x0E) request or response after the MEI type.
 *
 * @param {FieldReader} r
 * @param {string|null} dir
 */
function readDeviceId(r, dir) {
    r.field(1, "Read Device ID Code", v =>
        `Read Device ID Code: ${String(v).padStart(2, "0")} (${READ_DEVICE_ID_CODES[v] || "invalid"})`);
    if (dir !== "Response") {
        r.field(1, "Object Id", v => `Object Id: ${hexNum(v, 2)} (${objectName(v)})`);
        return;
    }
    r.field(1, "Conformity Level", v => `Conformity Level: ${hexNum(v, 2)} (${CONFORMITY_LEVELS[v] || "invalid"})`);
    r.field(1, "More Follows", v => `More Follows: ${hexNum(v, 2)} (${v === 0xFF ? "more objects available" : "no more objects"})`);
    r.field(1, "Next Object Id", v => `Next Object Id: ${hexNum(v, 2)}`);
    const count = r.field(1, "Number of Objects");
    for (let i = 0; i < count; i++) {
        const id = r.field(1, "Object Id", v => `Object ${i} Id: ${hexNum(v, 2)} (${objectName(v)})`);
        const len = r.field(1, "Object Length", v => `Object ${i} Length: ${v}`);
        if (len > 0) {
            r.field(len, "Object Value", (v, b) => `Object ${i} Value (${objectName(id)}): ${asciiOrHex(b)}`);
        }
    }
}

/**
 * @param {number} id
 * @returns {string}
 */
function objectName(id) {
    if (Object.prototype.hasOwnProperty.call(DEVICE_ID_OBJECTS, id)) return DEVICE_ID_OBJECTS[id];
    return id >= 0x80 ? "Private" : "Reserved";
}
