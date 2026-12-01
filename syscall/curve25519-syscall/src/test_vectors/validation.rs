use {super::ValidationCase, hex_literal::hex};

pub const EDWARDS_VALIDATION_CASES: &[ValidationCase] = &[
    ValidationCase {
        name: "identity",
        point: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: true,
    },
    ValidationCase {
        name: "basepoint",
        point: hex!("5866666666666666666666666666666666666666666666666666666666666666"),
        expected: true,
    },
    ValidationCase {
        name: "point in the prime-order subgroup",
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: true,
    },
    ValidationCase {
        name: "negation of the point",
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb136d"),
        expected: true,
    },
    ValidationCase {
        name: "point plus a point of order 8",
        point: hex!("22cacfbbf3985a2527ed452ee9fb70cff1f18b7c2fce4f17356ae861035b010c"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 1 of order 8",
        point: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 2 of order 4",
        point: hex!("0000000000000000000000000000000000000000000000000000000000000080"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 3 of order 8",
        point: hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 4 of order 2",
        point: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 5 of order 8",
        point: hex!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 6 of order 4",
        point: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        expected: true,
    },
    ValidationCase {
        name: "torsion point 7 of order 8",
        point: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
        expected: true,
    },
    ValidationCase {
        name: "identity with the sign bit set",
        point: hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        expected: true,
    },
    ValidationCase {
        name: "point of order 2 with the sign bit set",
        point: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "y = 2 is not on the curve",
        point: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        expected: false,
    },
    ValidationCase {
        name: "y = 2 with the sign bit set",
        point: hex!("0200000000000000000000000000000000000000000000000000000000000080"),
        expected: false,
    },
    ValidationCase {
        name: "Ristretto basepoint encoding",
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 0",
        point: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 0 with the sign bit set",
        point: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 1",
        point: hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 1 with the sign bit set",
        point: hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 2",
        point: hex!("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 2 with the sign bit set",
        point: hex!("efffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 3",
        point: hex!("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 3 with the sign bit set",
        point: hex!("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 4",
        point: hex!("f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 4 with the sign bit set",
        point: hex!("f1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 5",
        point: hex!("f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 5 with the sign bit set",
        point: hex!("f2ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 6",
        point: hex!("f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 6 with the sign bit set",
        point: hex!("f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 7",
        point: hex!("f4ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 7 with the sign bit set",
        point: hex!("f4ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 8",
        point: hex!("f5ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 8 with the sign bit set",
        point: hex!("f5ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 9",
        point: hex!("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 9 with the sign bit set",
        point: hex!("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 10",
        point: hex!("f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 10 with the sign bit set",
        point: hex!("f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 11",
        point: hex!("f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 11 with the sign bit set",
        point: hex!("f8ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 12",
        point: hex!("f9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 12 with the sign bit set",
        point: hex!("f9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 13",
        point: hex!("faffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 13 with the sign bit set",
        point: hex!("faffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 14",
        point: hex!("fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 14 with the sign bit set",
        point: hex!("fbffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 15",
        point: hex!("fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 15 with the sign bit set",
        point: hex!("fcffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 16",
        point: hex!("fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 16 with the sign bit set",
        point: hex!("fdffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 17",
        point: hex!("feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 17 with the sign bit set",
        point: hex!("feffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "non-canonical y = p + 18",
        point: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: true,
    },
    ValidationCase {
        name: "non-canonical y = p + 18 with the sign bit set",
        point: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: true,
    },
];

pub const RISTRETTO_VALIDATION_CASES: &[ValidationCase] = &[
    ValidationCase {
        name: "identity",
        point: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        expected: true,
    },
    ValidationCase {
        name: "basepoint",
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: true,
    },
    ValidationCase {
        name: "point",
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: true,
    },
    ValidationCase {
        name: "negation of the point",
        point: hex!("7c980f817f3c673a367a27a55d350ff2d1a43ff6f240b7b0db9d27ce77ec2b66"),
        expected: true,
    },
    ValidationCase {
        name: "identity with the high bit set",
        point: hex!("0000000000000000000000000000000000000000000000000000000000000080"),
        expected: false,
    },
    ValidationCase {
        name: "basepoint with the high bit set",
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2df6"),
        expected: false,
    },
    ValidationCase {
        name: "Edwards basepoint encoding",
        point: hex!("5866666666666666666666666666666666666666666666666666666666666666"),
        expected: false,
    },
    ValidationCase {
        name: "Edwards point of order 8 encoding",
        point: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-canonical field encodings (1)",
        point: hex!("00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-canonical field encodings (2)",
        point: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-canonical field encodings (3)",
        point: hex!("f3ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-canonical field encodings (4)",
        point: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (1)",
        point: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (2)",
        point: hex!("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (3)",
        point: hex!("ed57ffd8c914fb201471d1c3d245ce3c746fcbe63a3679d51b6a516ebebe0e20"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (4)",
        point: hex!("c34c4e1826e5d403b78e246e88aa051c36ccf0aafebffe137d148a2bf9104562"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (5)",
        point: hex!("c940e5a4404157cfb1628b108db051a8d439e1a421394ec4ebccb9ec92a8ac78"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (6)",
        point: hex!("47cfc5497c53dc8e61c91d17fd626ffb1c49e2bca94eed052281b510b1117a24"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (7)",
        point: hex!("f1c6165d33367351b0da8f6e4511010c68174a03b6581212c71c0e1d026c3c72"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative field elements (8)",
        point: hex!("87260f7a2f12495118360f02c26a470f450dadf34a413d21042b43b9d93e1309"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (1)",
        point: hex!("26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (2)",
        point: hex!("4eac077a713c57b4f4397629a4145982c661f48044dd3f96427d40b147d9742f"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (3)",
        point: hex!("de6a7b00deadc788eb6b6c8d20c0ae96c2f2019078fa604fee5b87d6e989ad7b"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (4)",
        point: hex!("bcab477be20861e01e4a0e295284146a510150d9817763caf1a6f4b422d67042"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (5)",
        point: hex!("2a292df7e32cababbd9de088d1d1abec9fc0440f637ed2fba145094dc14bea08"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (6)",
        point: hex!("f4a9e534fc0d216c44b218fa0c42d99635a0127ee2e53c712f70609649fdff22"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (7)",
        point: hex!("8268436f8c4126196cf64b3c7ddbda90746a378625f9813dd9b8457077256731"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: non-square x^2 (8)",
        point: hex!("2810e5cbc2cc4d4eece54f61c6f69758e289aa7ab440b3cbeaa21995c2f4232b"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (1)",
        point: hex!("3eb858e78f5a7254d8c9731174a94f76755fd3941c0ac93735c07ba14579630e"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (2)",
        point: hex!("a45fdc55c76448c049a1ab33f17023edfb2be3581e9c7aade8a6125215e04220"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (3)",
        point: hex!("d483fe813c6ba647ebbfd3ec41adca1c6130c2beeee9d9bf065c8d151c5f396e"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (4)",
        point: hex!("8a2e1d30050198c65a54483123960ccc38aef6848e1ec8f5f780e8523769ba32"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (5)",
        point: hex!("32888462f8b486c68ad7dd9610be5192bbeaf3b443951ac1a8118419d9fa097b"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (6)",
        point: hex!("227142501b9d4355ccba290404bde41575b037693cef1f438c47f8fbf35d1165"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (7)",
        point: hex!("5c37cc491da847cfeb9281d407efc41e15144c876e0170b499a96a22ed31e01e"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: negative x * y value (8)",
        point: hex!("445425117cb8c90edcbc7c1cc0e74f747f2c1efa5630a967c64f287792a48a4b"),
        expected: false,
    },
    ValidationCase {
        name: "RFC 9496 invalid encoding: s = -1, which causes y = 0 (1)",
        point: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: false,
    },
];
