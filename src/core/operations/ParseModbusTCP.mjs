/**
 * @author irish-bug []
 * @copyright Crown Copyright 2026
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import {fromHex} from "../lib/Hex.mjs";
import {FieldReader, decodePdu, hexBytes, hexNum} from "../lib/Modbus.mjs";
import Utils from "../Utils.mjs";
import OperationError from "../errors/OperationError.mjs";

const MODBUS_PORT = 502;
const MBAP_LENGTH = 7;

/**
 * Parse Modbus TCP operation
 */
class ParseModbusTCP extends Operation {

    /**
     * ParseModbusTCP constructor
     */
    constructor() {
        super();

        this.name = "Parse Modbus TCP";
        this.module = "Default";
        this.description = [
            "Translates a Modbus TCP packet into its fields, listing the offset, bytes and meaning of each one.",
            "<br><br>",
            "The input can be a whole Ethernet frame (as copied from Wireshark), an IPv4 packet, a TCP segment or just the Modbus TCP ADU (the 7-byte MBAP header followed by the PDU). ",
            "In <i>Auto</i> mode the starting layer is detected. Header lengths are read from the IPv4 IHL and the TCP data offset fields, and the IPv4 total length is used to drop Ethernet padding. ",
            "Several Modbus ADUs in one TCP segment are each decoded.",
            "<br><br>",
            "Requests and responses with the same function code have different layouts. When TCP headers are present, port 502 tells them apart; otherwise the shape of the PDU is used, or you can set the direction.",
            "<br><br>",
            "Decodes the public function codes in the MODBUS Application Protocol Specification V1.1b3, including exception responses, diagnostics sub-functions and Read Device Identification. CANopen General Reference (43 / 13) and user-defined function codes are shown as raw data."
        ].join("");
        this.infoURL = "https://wikipedia.org/wiki/Modbus";
        this.inputType = "string";
        this.outputType = "json";
        this.presentType = "html";
        this.args = [
            {
                name: "Input format",
                type: "option",
                value: ["Hex", "Raw"]
            },
            {
                name: "Input starts at",
                type: "option",
                value: ["Auto", "Ethernet frame", "IPv4 header", "TCP header", "Modbus TCP (MBAP) header"]
            },
            {
                name: "Direction",
                type: "option",
                value: ["Auto", "Request", "Response"]
            }
        ];
    }

    /**
     * @param {string} input
     * @param {Object[]} args
     * @returns {Object[]}
     */
    run(input, args) {
        const [format, startArg, directionArg] = args;

        let bytes;
        if (format === "Hex") {
            bytes = new Uint8Array(fromHex(input));
        } else if (format === "Raw") {
            bytes = new Uint8Array(Utils.strToArrayBuffer(input));
        } else {
            throw new OperationError("Unrecognised input format.");
        }
        if (bytes.length === 0) {
            throw new OperationError("No input. Paste a Modbus TCP packet as hex.");
        }

        const rows = [];
        let start = startArg === "Auto" ? detectStart(bytes) : startArg;
        let pos = 0, end = bytes.length, portDirection = null;

        if (start === "Ethernet frame") {
            pos = parseEthernet(bytes, rows);
            start = "IPv4 header";
        }
        if (start === "IPv4 header") {
            [pos, end] = parseIPv4(bytes, pos, rows);
            start = "TCP header";
        }
        if (start === "TCP header") {
            [pos, portDirection] = parseTCP(bytes, pos, end, rows);
            if (pos === end) {
                new FieldReader(bytes, 0, rows, "TCP").note("Note: this TCP segment carries no Modbus data");
                return rows;
            }
        }

        if (end - pos < MBAP_LENGTH + 1) {
            throw new OperationError(`Need at least ${MBAP_LENGTH + 1} bytes for a Modbus TCP ADU (the 7-byte MBAP header and a function code), but there ${end - pos === 1 ? "is" : "are"} ${end - pos}.`);
        }

        while (pos < end) {
            pos = parseADU(bytes, pos, end, rows, directionArg, portDirection);
        }
        return rows;
    }

    /**
     * Displays the fields as a table, like a protocol breakdown slide
     *
     * @param {Object[]} rows
     * @returns {html}
     */
    present(rows) {
        let html = `<table class='table table-sm table-bordered table-nonfluid'>
            <tr><th>Layer</th><th>Offset</th><th>Hex Data</th><th>Description</th></tr>`;
        let lastLayer = null;
        for (const row of rows) {
            const layer = row.Layer === lastLayer ? "" : row.Layer;
            lastLayer = row.Layer;
            html += `<tr>
                <td>${Utils.escapeHtml(layer)}</td>
                <td>${Utils.escapeHtml(String(row.Offset))}</td>
                <td style='font-family: monospace; word-break: break-word'>${Utils.escapeHtml(row["Hex Data"])}</td>
                <td>${Utils.escapeHtml(row.Description)}</td>
            </tr>`;
        }
        html += "</table>";
        return html;
    }

}


/**
 * Reads a big-endian 16-bit integer.
 *
 * @param {Uint8Array} b
 * @param {number} i
 * @returns {number}
 */
function u16(b, i) {
    return (b[i] << 8) | b[i + 1];
}

/**
 * Works out which layer the input starts at.
 *
 * @param {Uint8Array} b
 * @returns {string}
 */
function detectStart(b) {
    // A bare ADU whose MBAP length exactly matches the input is the most specific match.
    if (b.length >= MBAP_LENGTH + 1 && u16(b, 2) === 0 && u16(b, 4) === b.length - 6) {
        return "Modbus TCP (MBAP) header";
    }
    if (b.length >= 14 && (u16(b, 12) === 0x0800 || u16(b, 12) === 0x8100)) {
        return "Ethernet frame";
    }
    if (b.length >= 20 && (b[0] >> 4) === 4 && (b[0] & 0x0f) >= 5 && b[9] === 6) {
        return "IPv4 header";
    }
    if (b.length >= 20 && (u16(b, 0) === MODBUS_PORT || u16(b, 2) === MODBUS_PORT) && (b[12] >> 4) >= 5) {
        return "TCP header";
    }
    return "Modbus TCP (MBAP) header";
}

/**
 * Decodes an Ethernet II header, with an optional 802.1Q VLAN tag.
 *
 * @param {Uint8Array} b
 * @param {Object[]} rows
 * @returns {number} offset of the IPv4 header
 */
function parseEthernet(b, rows) {
    if (b.length < 14) {
        throw new OperationError(`Need at least 14 bytes for an Ethernet II header, but there are ${b.length}.`);
    }
    const r = new FieldReader(b, 0, rows, "Ethernet II");
    const mac = bytes => Array.from(bytes, x => x.toString(16).padStart(2, "0").toUpperCase()).join(":");
    r.field(6, "Destination MAC", (v, m) => `Destination MAC: ${mac(m)}`);
    r.field(6, "Source MAC", (v, m) => `Source MAC: ${mac(m)}`);
    let etherType = u16(b, 12);
    if (etherType === 0x8100) {
        r.field(2, "EtherType", () => "EtherType: 802.1Q VLAN tag (0x8100)");
        if (b.length < 18) throw new OperationError("The Ethernet frame ends inside its VLAN tag.");
        r.field(2, "VLAN Tag", v => `VLAN ID: ${v & 0x0fff}, Priority: ${v >> 13}`);
        etherType = u16(b, 16);
    }
    r.field(2, "EtherType", v => `EtherType: ${v === 0x0800 ? "IPv4" : "unknown"} (${hexNum(v, 4)})`);
    if (etherType !== 0x0800) {
        throw new OperationError(`The Ethernet frame does not carry IPv4 (EtherType ${hexNum(etherType, 4)}). Only Modbus over IPv4 is supported.`);
    }
    return r.pos;
}

/**
 * Decodes an IPv4 header. Its length comes from the IHL field, and the
 * total length field marks where the packet ends.
 *
 * @param {Uint8Array} b
 * @param {number} start
 * @param {Object[]} rows
 * @returns {number[]} offset of the TCP header and offset of the end of the packet
 */
function parseIPv4(b, start, rows) {
    if (b.length - start < 20) {
        throw new OperationError(`Need at least 20 bytes for an IPv4 header at offset ${start}, but there are ${b.length - start}.`);
    }
    const version = b[start] >> 4, headerLength = (b[start] & 0x0f) * 4;
    if (version !== 4) {
        throw new OperationError(`Expected an IPv4 header at offset ${start}, but the version is ${version}. Only Modbus over IPv4 is supported.`);
    }
    if (headerLength < 20) {
        throw new OperationError(`The IPv4 header length is ${headerLength} bytes; it must be at least 20.`);
    }
    const r = new FieldReader(b.subarray(start), start, rows, "IPv4");
    r.field(1, "Version and Header Length", () => `Version 4, Header Length ${headerLength} bytes`);
    r.field(1, "Differentiated Services Field", v => `Differentiated Services Field: ${hexNum(v, 2)}`);
    const totalLength = r.field(2, "Total Length", v => `Total Length: ${v} bytes`);
    r.field(2, "Identification", v => `Identification: ${v} (${hexNum(v, 4)})`);
    r.field(2, "Flags and Fragment Offset", v => {
        const flags = [];
        if (v & 0x4000) flags.push("Don't Fragment");
        if (v & 0x2000) flags.push("More Fragments");
        return `Flags: ${flags.length ? flags.join(", ") : "none"}, Fragment Offset: ${v & 0x1fff}`;
    });
    r.field(1, "Time to Live", v => `Time to Live (TTL): ${v}`);
    const protocol = r.field(1, "Protocol", v => `Protocol: ${v === 6 ? "TCP" : "not TCP"} (${v})`);
    r.field(2, "Header Checksum", v => `Header Checksum: ${hexNum(v, 4)}`);
    const ip = bytes => Array.from(bytes).join(".");
    r.field(4, "Source IP", (v, a) => `Source IP: ${ip(a)}`);
    r.field(4, "Destination IP", (v, a) => `Destination IP: ${ip(a)}`);
    if (headerLength > 20) {
        if (b.length - start < headerLength) {
            throw new OperationError(`The IPv4 header says it is ${headerLength} bytes long, but the input ends first.`);
        }
        r.field(headerLength - 20, "Options", (v, o) => `Options: ${hexBytes(o)}`);
    }
    if (protocol !== 6) {
        throw new OperationError(`The IPv4 packet carries protocol ${protocol}, not TCP (6).`);
    }

    // Trust the total length over the input length: Ethernet pads short frames.
    let end = start + totalLength;
    if (totalLength < headerLength) {
        r.note(`Warning: Total Length (${totalLength}) is shorter than the header; using the input length instead`);
        end = b.length;
    } else if (end > b.length) {
        r.note(`Warning: Total Length says ${totalLength} bytes, but only ${b.length - start} are present; the packet may be cut short`);
        end = b.length;
    } else if (end < b.length) {
        r.note(`Note: ignoring ${b.length - end} byte${b.length - end === 1 ? "" : "s"} after the end of the IPv4 packet (Ethernet padding)`);
    }
    return [start + headerLength, end];
}

/**
 * Decodes a TCP header. Its length comes from the data offset, the top
 * four bits of the 16-bit data offset and flags field.
 *
 * @param {Uint8Array} b
 * @param {number} start
 * @param {number} end
 * @param {Object[]} rows
 * @returns {Array} offset of the TCP payload, and "Request", "Response" or null from the ports
 */
function parseTCP(b, start, end, rows) {
    if (end - start < 20) {
        throw new OperationError(`Need at least 20 bytes for a TCP header at offset ${start}, but there are ${end - start}.`);
    }
    const r = new FieldReader(b.subarray(start, end), start, rows, "TCP");
    const port = label => v => `${label}: ${v}${v === MODBUS_PORT ? " (Modbus)" : ""}`;
    const srcPort = r.field(2, "Source Port", port("Source Port"));
    const dstPort = r.field(2, "Destination Port", port("Destination Port"));
    r.field(4, "Sequence Number");
    r.field(4, "Acknowledgment Number");
    const flagNames = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"];
    let headerLength = 0;
    r.field(2, "Header Length and Flags", v => {
        headerLength = (v >> 12) * 4;
        const flags = flagNames.filter((name, i) => v & (1 << i));
        return `Header Length: ${headerLength} bytes, Flags: ${flags.length ? flags.join(", ") : "none"}`;
    });
    r.field(2, "Window Size");
    r.field(2, "TCP Checksum", v => `TCP Checksum: ${hexNum(v, 4)}`);
    r.field(2, "Urgent Pointer");
    if (headerLength < 20) {
        throw new OperationError(`The TCP header length is ${headerLength} bytes; it must be at least 20.`);
    }
    if (headerLength > end - start) {
        throw new OperationError(`The TCP header says it is ${headerLength} bytes long, but only ${end - start} bytes are left.`);
    }
    if (headerLength > 20) {
        r.field(headerLength - 20, "Options", (v, o) => `Options: ${hexBytes(o)}`);
    }

    let direction = null;
    if (dstPort === MODBUS_PORT && srcPort !== MODBUS_PORT) direction = "Request";
    else if (srcPort === MODBUS_PORT && dstPort !== MODBUS_PORT) direction = "Response";
    return [start + headerLength, direction];
}

/**
 * Decodes one Modbus TCP ADU: the MBAP header and the PDU it frames.
 *
 * @param {Uint8Array} b
 * @param {number} start
 * @param {number} end
 * @param {Object[]} rows
 * @param {string} directionArg
 * @param {string|null} portDirection
 * @returns {number} offset after this ADU
 */
function parseADU(b, start, end, rows, directionArg, portDirection) {
    const r = new FieldReader(b.subarray(start, end), start, rows, "Modbus TCP");
    if (end - start < MBAP_LENGTH) {
        r.rest("Warning: trailing bytes too short for another MBAP header");
        return end;
    }

    r.field(2, "Transaction ID");
    r.field(2, "Protocol ID", v => v === 0 ?
        "Protocol ID: 0 (Modbus, always 0)" :
        `Protocol ID: ${v} (Warning: should be 0 for Modbus)`);
    const available = end - start - 6;
    const length = r.field(2, "Length", v => {
        let d = `Length: ${v} bytes to follow`;
        if (v < 2) d += " (Warning: must be at least 2, for the Unit ID and a function code)";
        else if (v > available) d += ` (Warning: only ${available} follow)`;
        return d;
    });
    r.field(1, "Unit ID");

    // Use the length field to find the end of this ADU, unless it is impossible.
    let pduEnd = start + 6 + length;
    if (length < 2 || pduEnd > end) pduEnd = end;
    const pduStart = start + MBAP_LENGTH;
    decodePdu(b.subarray(pduStart, pduEnd), pduStart, rows, directionArg, portDirection);
    return pduEnd;
}

export default ParseModbusTCP;
