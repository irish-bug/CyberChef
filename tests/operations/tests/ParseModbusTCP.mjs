/**
 * Parse Modbus TCP tests.
 *
 * Expected values come from the MODBUS Application Protocol Specification V1.1b3
 * examples and from a worked Ethernet / IPv4 / TCP / Modbus breakdown.
 *
 * @author irish-bug []
 * @copyright Crown Copyright 2026
 * @license Apache-2.0
 */
import TestRegister from "../../lib/TestRegister.mjs";

// Read Coils request from 192.168.1.50 to 192.168.1.20:502, as a whole Ethernet frame
const READ_COILS_FRAME = `00 00 A7 12 34 56 00 0C 29 4F A1 33 08 00 45 00 00 34 00
02 40 00 40 06 B7 1F C0 A8 01 32 C0 A8 01 14 CF 55 01 F6
00 00 00 01 00 00 00 01 50 18 04 00 AB CD 00 00 00 02
00 00 00 06 01 01 00 00 00 01`;

/**
 * Builds a recipe that parses Modbus TCP, then lists one field of every row.
 *
 * @param {string[]} args - Parse Modbus TCP arguments
 * @param {string} field - row field to list
 * @returns {Object[]}
 */
function listing(args, field="Description") {
    return [
        {op: "Parse Modbus TCP", args},
        {op: "JPath expression", args: [`$[*]['${field}']`, "\\n"]}
    ];
}

/**
 * Quotes each line, as JPath expression outputs JSON strings.
 *
 * @param {string[]} lines
 * @returns {string}
 */
function quoted(lines) {
    return lines.map(l => JSON.stringify(l)).join("\n");
}

const AUTO = ["Hex", "Auto", "Auto"];

TestRegister.addTests([
    {
        name: "Parse Modbus TCP: Ethernet frame, every layer decoded",
        input: READ_COILS_FRAME,
        expectedOutput: quoted([
            "Destination MAC: 00:00:A7:12:34:56",
            "Source MAC: 00:0C:29:4F:A1:33",
            "EtherType: IPv4 (0x0800)",
            "Version 4, Header Length 20 bytes",
            "Differentiated Services Field: 0x00",
            "Total Length: 52 bytes",
            "Identification: 2 (0x0002)",
            "Flags: Don't Fragment, Fragment Offset: 0",
            "Time to Live (TTL): 64",
            "Protocol: TCP (6)",
            "Header Checksum: 0xB71F",
            "Source IP: 192.168.1.50",
            "Destination IP: 192.168.1.20",
            "Source Port: 53077",
            "Destination Port: 502 (Modbus)",
            "Sequence Number: 1",
            "Acknowledgment Number: 1",
            "Header Length: 20 bytes, Flags: PSH, ACK",
            "Window Size: 1024",
            "TCP Checksum: 0xABCD",
            "Urgent Pointer: 0",
            "Transaction ID: 2",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 6 bytes to follow",
            "Unit ID: 1",
            "Function Code: 01 (Read Coils)",
            "Starting Address: Coil 0",
            "Quantity: 1 Coil",
        ]),
        recipeConfig: listing(AUTO),
    },
    {
        name: "Parse Modbus TCP: Ethernet frame, absolute offsets",
        input: READ_COILS_FRAME,
        expectedOutput: [
            0, 6, 12,
            14, 15, 16, 18, 20, 22, 23, 24, 26, 30,
            34, 36, 38, 42, 46, 48, 50, 52,
            54, 56, 58, 60,
            61, 62, 64
        ].join("\n"),
        recipeConfig: listing(AUTO, "Offset"),
    },
    {
        name: "Parse Modbus TCP: Ethernet frame, layers and direction from port 502",
        input: READ_COILS_FRAME,
        expectedOutput: quoted([
            ...Array(3).fill("Ethernet II"),
            ...Array(10).fill("IPv4"),
            ...Array(8).fill("TCP"),
            ...Array(4).fill("Modbus TCP"),
            ...Array(3).fill("Modbus PDU (Request)"),
        ]),
        recipeConfig: listing(AUTO, "Layer"),
    },
    {
        name: "Parse Modbus TCP: Ethernet frame with explicit start",
        input: READ_COILS_FRAME,
        expectedOutput: "\"Quantity: 1 Coil\"",
        recipeConfig: [
            {op: "Parse Modbus TCP", args: ["Hex", "Ethernet frame", "Auto"]},
            {op: "JPath expression", args: ["$[-1:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: TCP header length from the data offset field",
        // TCP data offset 8 (32 bytes, with timestamp options), source port 502, so a response
        input: "00 0C 29 4F A1 33 00 00 A7 12 34 56 08 00 45 00 00 3E 00 03 40 00 40 06 00 00 C0 A8 01 14 C0 A8 01 32 " +
            "01 F6 CF 55 00 00 00 01 00 00 00 0D 80 18 04 00 AB CD 00 00 01 01 08 0A 00 00 00 64 00 00 00 32 " +
            "00 02 00 00 00 04 01 01 01 01",
        expectedOutput: quoted([
            "Header Length: 32 bytes, Flags: PSH, ACK",
            "Window Size: 1024",
            "TCP Checksum: 0xABCD",
            "Urgent Pointer: 0",
            "Options: 01 01 08 0A 00 00 00 64 00 00 00 32",
            "Transaction ID: 2",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 4 bytes to follow",
            "Unit ID: 1",
            "Function Code: 01 (Read Coils)",
            "Byte Count: 1",
            "Coil Status +0 to +7 (LSB first): 10000000",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[17:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Ethernet padding ignored using the IPv4 total length",
        input: READ_COILS_FRAME + " 00 00 00 00",
        expectedOutput: quoted([
            "Note: ignoring 4 bytes after the end of the IPv4 packet (Ethernet padding)",
            "Quantity: 1 Coil",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[13,28].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: TCP segment with no payload",
        input: "CF 55 01 F6 00 00 00 01 00 00 00 01 50 10 04 00 AB CD 00 00",
        expectedOutput: "\"Note: this TCP segment carries no Modbus data\"",
        recipeConfig: [
            {op: "Parse Modbus TCP", args: ["Hex", "TCP header", "Auto"]},
            {op: "JPath expression", args: ["$[-1:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Read Coils response",
        input: "00 02 00 00 00 04 01 01 01 01",
        expectedOutput: quoted([
            "Transaction ID: 2",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 4 bytes to follow",
            "Unit ID: 1",
            "Function Code: 01 (Read Coils)",
            "Byte Count: 1",
            "Coil Status +0 to +7 (LSB first): 10000000",
        ]),
        recipeConfig: listing(AUTO),
    },
    {
        name: "Parse Modbus TCP: exception response",
        input: "00 02 00 00 00 03 01 81 02",
        expectedOutput: quoted([
            "Transaction ID: 2",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 3 bytes to follow",
            "Unit ID: 1",
            "Function Code: 0x81 (Exception response to 01 Read Coils)",
            "Exception Code: 02 (Illegal Data Address)",
        ]),
        recipeConfig: listing(AUTO),
    },
    {
        name: "Parse Modbus TCP: Read Holding Registers request (spec 6.3)",
        input: "00 05 00 00 00 06 01 03 00 6B 00 03",
        expectedOutput: quoted([
            "Function Code: 03 (Read Holding Registers)",
            "Starting Address: Holding Register 107",
            "Quantity: 3 Holding Registers",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Read Holding Registers response (spec 6.3)",
        input: "00 05 00 00 00 09 01 03 06 02 2B 00 00 00 64",
        expectedOutput: quoted([
            "Function Code: 03 (Read Holding Registers)",
            "Byte Count: 6",
            "Holding Register +0: 555 (0x022B)",
            "Holding Register +1: 0 (0x0000)",
            "Holding Register +2: 100 (0x0064)",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Write Multiple Registers request (spec 6.12)",
        input: "00 09 00 00 00 0B 01 10 00 01 00 02 04 00 0A 01 02",
        expectedOutput: quoted([
            "Function Code: 16 / 0x10 (Write Multiple Registers)",
            "Starting Address: Holding Register 1",
            "Quantity of Registers: 2 Holding Registers",
            "Byte Count: 4",
            "Register Value +0: 10 (0x000A)",
            "Register Value +1: 258 (0x0102)",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Write Single Coil",
        input: "00 0C 00 00 00 06 01 05 00 AC FF 00",
        expectedOutput: quoted([
            "Function Code: 05 (Write Single Coil)",
            "Output Address: Coil 172",
            "Output Value: ON (0xFF00)",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: ambiguous PDU decoded as a request with a note",
        // Read Coils response from spec 6.1, which is also a valid request shape
        input: "00 01 00 00 00 06 01 01 03 CD 6B 05",
        expectedOutput: quoted([
            "Function Code: 01 (Read Coils)",
            "Note: could not tell from its length whether this PDU is a request or a response; decoded as a request. Set Direction to override.",
            "Starting Address: Coil 973",
            "Quantity: 27397 Coils",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Direction set to Response (spec 6.1)",
        input: "00 01 00 00 00 06 01 01 03 CD 6B 05",
        expectedOutput: quoted([
            "Function Code: 01 (Read Coils)",
            "Byte Count: 3",
            "Coil Status +0 to +7 (LSB first): 10110011",
            "Coil Status +8 to +15 (LSB first): 11010110",
            "Coil Status +16 to +23 (LSB first): 10100000",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: ["Hex", "Auto", "Response"]},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: Read Device Identification response",
        input: "00 01 00 00 00 1C 01 2B 0E 01 01 00 00 03 " +
            "00 06 56 65 6E 64 6F 72 01 04 50 43 2D 31 02 04 56 31 2E 30",
        expectedOutput: quoted([
            "Function Code: 43 / 0x2B (Encapsulated Interface Transport)",
            "MEI Type: 14 / 0x0E (Read Device Identification)",
            "Read Device ID Code: 01 (basic identification, stream access)",
            "Conformity Level: 0x01 (basic identification, stream access only)",
            "More Follows: 0x00 (no more objects)",
            "Next Object Id: 0x00",
            "Number of Objects: 3",
            "Object 0 Id: 0x00 (VendorName)",
            "Object 0 Length: 6",
            "Object 0 Value (VendorName): \"Vendor\"",
            "Object 1 Id: 0x01 (ProductCode)",
            "Object 1 Length: 4",
            "Object 1 Value (ProductCode): \"PC-1\"",
            "Object 2 Id: 0x02 (MajorMinorRevision)",
            "Object 2 Length: 4",
            "Object 2 Value (MajorMinorRevision): \"V1.0\"",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: two ADUs in one segment",
        input: "00 0B 00 00 00 03 01 90 02 00 0C 00 00 00 06 01 05 00 AC FF 00",
        expectedOutput: quoted([
            "Transaction ID: 11",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 3 bytes to follow",
            "Unit ID: 1",
            "Function Code: 0x90 (Exception response to 16 / 0x10 Write Multiple Registers)",
            "Exception Code: 02 (Illegal Data Address)",
            "Transaction ID: 12",
            "Protocol ID: 0 (Modbus, always 0)",
            "Length: 6 bytes to follow",
            "Unit ID: 1",
            "Function Code: 05 (Write Single Coil)",
            "Output Address: Coil 172",
            "Output Value: ON (0xFF00)",
        ]),
        recipeConfig: listing(AUTO),
    },
    {
        name: "Parse Modbus TCP: truncated PDU",
        input: "00 00 00 00 00 06 01 16 00 00 00 00",
        expectedOutput: quoted([
            "Function Code: 22 / 0x16 (Mask Write Register)",
            "Reference Address: Holding Register 0",
            "And_Mask: 0x0000",
            "Warning: the PDU ends early: Or_Mask needs 2 bytes but only 0 remain",
        ]),
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
            {op: "JPath expression", args: ["$[4:].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: non-zero protocol ID warns",
        input: "00 01 00 07 00 06 01 03 00 00 00 01",
        expectedOutput: "\"Protocol ID: 7 (Warning: should be 0 for Modbus)\"",
        recipeConfig: [
            {op: "Parse Modbus TCP", args: ["Hex", "Modbus TCP (MBAP) header", "Auto"]},
            {op: "JPath expression", args: ["$[1].Description", "\\n"]}
        ],
    },
    {
        name: "Parse Modbus TCP: too short",
        input: "00 02 00 00 00 06",
        expectedOutput: "Need at least 8 bytes for a Modbus TCP ADU (the 7-byte MBAP header and a function code), but there are 6.",
        recipeConfig: [
            {op: "Parse Modbus TCP", args: AUTO},
        ],
    },
]);
