use {super::MultiplicationCase, hex_literal::hex};

pub const EDWARDS_MULTIPLICATION_CASES: &[MultiplicationCase] = &[
    MultiplicationCase {
        name: "scalar and point",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "28df0f9f1960b5c5a23adfe2e045f32ad42b42ea5e19906695cf922081385ef7"
        )),
    },
    MultiplicationCase {
        name: "scalar and basepoint",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("5866666666666666666666666666666666666666666666666666666666666666"),
        expected: Some(hex!(
            "f2511653016045d558294e4cd3f8d74bc58abbafcad521e36328ffd2a1dbea46"
        )),
    },
    MultiplicationCase {
        name: "scalar and identity",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar zero and point",
        scalar: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar one and point",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"
        )),
    },
    MultiplicationCase {
        name: "scalar 8 and point",
        scalar: hex!("0800000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "0dae2842a1d1418ccdc406fbacc4b0ae091f64334950ac6692986c61da8fea93"
        )),
    },
    MultiplicationCase {
        name: "scalar 2^252 and point",
        scalar: hex!("0000000000000000000000000000000000000000000000000000000000000010"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "20768ddd1f44eb077047cd157d92a77429a1d535404e46e293326e99abafd628"
        )),
    },
    MultiplicationCase {
        name: "scalar l - 1 and point",
        scalar: hex!("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb136d"
        )),
    },
    MultiplicationCase {
        name: "scalar l and point",
        scalar: hex!("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar l + 1 and point",
        scalar: hex!("eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar 2^255 - 1 and point",
        scalar: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar one with the high bit set and point",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar 2^256 - 1 and point",
        scalar: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        point: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar 8 and point of order 8",
        scalar: hex!("0800000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar and point of order 8",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: Some(hex!(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"
        )),
    },
    MultiplicationCase {
        name: "scalar and point with a torsion component",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("22cacfbbf3985a2527ed452ee9fb70cff1f18b7c2fce4f17356ae861035b010c"),
        expected: Some(hex!(
            "fb92ee1763b9ad1160dbf1a79fd5098fb6a3c5f1be1fe9e6ba2e8fd3cba1373e"
        )),
    },
    MultiplicationCase {
        name: "scalar and non-canonical identity (y = p + 1)",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar and non-canonical point of order 4 (y = p)",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar and identity with the sign bit set",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar and non-canonical point (y = p + 3)",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: Some(hex!(
            "8c3e0e7edf78b880126cac545be0048964a32cd94aee5457e8b147fd55f3e859"
        )),
    },
    MultiplicationCase {
        name: "scalar one and non-canonical point (y = p + 18) with the sign bit set",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: Some(hex!(
            "1200000000000000000000000000000000000000000000000000000000000080"
        )),
    },
    MultiplicationCase {
        name: "scalar and point not on the curve",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar l and point not on the curve",
        scalar: hex!("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
];

pub const RISTRETTO_MULTIPLICATION_CASES: &[MultiplicationCase] = &[
    MultiplicationCase {
        name: "scalar and point",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "3455503f11bcaf36b1c38466708e1ac89178c568a0159311b3a5207833825f11"
        )),
    },
    MultiplicationCase {
        name: "scalar and identity",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar zero and point",
        scalar: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "scalar one and point",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"
        )),
    },
    MultiplicationCase {
        name: "scalar 8 and point",
        scalar: hex!("0800000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "e03a0b80cf141c99403b5e36db71be946b31d5a55f0ba1e70832025ee6f0ef0b"
        )),
    },
    MultiplicationCase {
        name: "scalar 2^252 and point",
        scalar: hex!("0000000000000000000000000000000000000000000000000000000000000010"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "442a5fdce97118039cb177b0efe674a1dee27ce74f1487c5b32964f5d8dbe761"
        )),
    },
    MultiplicationCase {
        name: "scalar l - 1 and point",
        scalar: hex!("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "7c980f817f3c673a367a27a55d350ff2d1a43ff6f240b7b0db9d27ce77ec2b66"
        )),
    },
    MultiplicationCase {
        name: "scalar l and point",
        scalar: hex!("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar l + 1 and point",
        scalar: hex!("eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar 2^255 - 1 and point",
        scalar: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar one with the high bit set and point",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar 2^256 - 1 and point",
        scalar: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        point: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 0 of the generator",
        scalar: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 1 of the generator",
        scalar: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 2 of the generator",
        scalar: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "6a493210f7499cd17fecb510ae0cea23a110e8d5b901f8acadd3095c73a3b919"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 3 of the generator",
        scalar: hex!("0300000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "94741f5d5d52755ece4f23f044ee27d5d1ea1e2bd196b462166b16152a9d0259"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 4 of the generator",
        scalar: hex!("0400000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "da80862773358b466ffadfe0b3293ab3d9fd53c5ea6c955358f568322daf6a57"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 5 of the generator",
        scalar: hex!("0500000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "e882b131016b52c1d3337080187cf768423efccbb517bb495ab812c4160ff44e"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 6 of the generator",
        scalar: hex!("0600000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "f64746d3c92b13050ed8d80236a7f0007c3b3f962f5ba793d19a601ebb1df403"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 7 of the generator",
        scalar: hex!("0700000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "44f53520926ec81fbd5a387845beb7df85a96a24ece18738bdcfa6a7822a176d"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 8 of the generator",
        scalar: hex!("0800000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "903293d8f2287ebe10e2374dc1a53e0bc887e592699f02d077d5263cdd55601c"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 9 of the generator",
        scalar: hex!("0900000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "02622ace8f7303a31cafc63f8fc48fdc16e1c8c8d234b2f0d6685282a9076031"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 10 of the generator",
        scalar: hex!("0a00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "20706fd788b2720a1ed2a5dad4952b01f413bcf0e7564de8cdc816689e2db95f"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 11 of the generator",
        scalar: hex!("0b00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 12 of the generator",
        scalar: hex!("0c00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "e4549ee16b9aa03099ca208c67adafcafa4c3f3e4e5303de6026e3ca8ff84460"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 13 of the generator",
        scalar: hex!("0d00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "aa52e000df2e16f55fb1032fc33bc42742dad6bd5a8fc0be0167436c5948501f"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 14 of the generator",
        scalar: hex!("0e00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "46376b80f409b29dc2b5f6f0c52591990896e5716f41477cd30085ab7f10301e"
        )),
    },
    MultiplicationCase {
        name: "RFC 9496 multiple 15 of the generator",
        scalar: hex!("0f00000000000000000000000000000000000000000000000000000000000000"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        expected: Some(hex!(
            "e0c418f7c8d9c4cdd7395b93ea124f3ad99021bb681dfc3302a9d99a2e53e64e"
        )),
    },
    MultiplicationCase {
        name: "scalar and point with a non-canonical field encoding",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar and point with a negative field element",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar and point with a non-square x^2",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar and point with the high bit set",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2df6"),
        expected: None,
    },
    MultiplicationCase {
        name: "scalar and Edwards basepoint encoding",
        scalar: hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        point: hex!("5866666666666666666666666666666666666666666666666666666666666666"),
        expected: None,
    },
];
