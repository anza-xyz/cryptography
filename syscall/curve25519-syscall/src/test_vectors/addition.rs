use {super::GroupOperationCase, hex_literal::hex};

pub const EDWARDS_ADDITION_CASES: &[GroupOperationCase] = &[
    GroupOperationCase {
        name: "two points",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
        expected: Some(hex!(
            "8a493c87125825ef24a74511971e605101d354352f7272a4cca4e9158be5943e"
        )),
    },
    GroupOperationCase {
        name: "point and identity",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"
        )),
    },
    GroupOperationCase {
        name: "identity and point",
        left: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"
        )),
    },
    GroupOperationCase {
        name: "identity and identity",
        left: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "point and itself",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "8bd01805421f9c4fce1b80b04f06a819ddb112d8f06b805ca46fdcbcc9ec276d"
        )),
    },
    GroupOperationCase {
        name: "point and its negation",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb136d"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "point and point of order 8",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: Some(hex!(
            "22cacfbbf3985a2527ed452ee9fb70cff1f18b7c2fce4f17356ae861035b010c"
        )),
    },
    GroupOperationCase {
        name: "point of order 8 and itself",
        left: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        right: hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000080"
        )),
    },
    GroupOperationCase {
        name: "point of order 4 and itself",
        left: hex!("0000000000000000000000000000000000000000000000000000000000000080"),
        right: hex!("0000000000000000000000000000000000000000000000000000000000000080"),
        expected: Some(hex!(
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
        )),
    },
    GroupOperationCase {
        name: "point of order 2 and itself",
        left: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        right: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "point with a torsion component and point",
        left: hex!("22cacfbbf3985a2527ed452ee9fb70cff1f18b7c2fce4f17356ae861035b010c"),
        right: hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
        expected: Some(hex!(
            "2300706397963732afccdb29629e937430c03deb6f5cf6e5fa1db5d2786d253a"
        )),
    },
    GroupOperationCase {
        name: "non-canonical identity (y = p + 1) and point",
        left: hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"
        )),
    },
    GroupOperationCase {
        name: "point and non-canonical point of order 4 (y = p)",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        expected: Some(hex!(
            "0ebaf1a4b023657a7e1649548e1131db95e48b8d6dd8c9403a511b73194ae7c6"
        )),
    },
    GroupOperationCase {
        name: "identity with the sign bit set and point",
        left: hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: Some(hex!(
            "202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"
        )),
    },
    GroupOperationCase {
        name: "non-canonical point (y = p + 3) and identity",
        left: hex!("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        right: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "0300000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "point and non-canonical point (y = p + 18) with the sign bit set",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: Some(hex!(
            "62b8ad6a4cfb83d83f5b49f676c83263af05fcbc6b4195199e5b9d36ad67fe21"
        )),
    },
    GroupOperationCase {
        name: "point and point of order 2 with the sign bit set",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
        expected: Some(hex!(
            "cdd24fdb638e04a847382c5b01c22f17f581c136150b7c7b79483ba9e604ec12"
        )),
    },
    GroupOperationCase {
        name: "left operand not on the curve",
        left: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        expected: None,
    },
    GroupOperationCase {
        name: "right operand not on the curve",
        left: hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        right: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
    GroupOperationCase {
        name: "both operands not on the curve",
        left: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
];

pub const RISTRETTO_ADDITION_CASES: &[GroupOperationCase] = &[
    GroupOperationCase {
        name: "two points",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
        expected: Some(hex!(
            "fca0886a4482923d1f165001eb7ee6cbc0d0cce0e318c27b814fb85b828e8437"
        )),
    },
    GroupOperationCase {
        name: "point and identity",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"
        )),
    },
    GroupOperationCase {
        name: "identity and point",
        left: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"
        )),
    },
    GroupOperationCase {
        name: "identity and identity",
        left: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        right: hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "point and itself",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: Some(hex!(
            "9e802ed9ee45489496291b828607cac45df952ecff2045e6e549c108928e611b"
        )),
    },
    GroupOperationCase {
        name: "point and its negation",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("7c980f817f3c673a367a27a55d350ff2d1a43ff6f240b7b0db9d27ce77ec2b66"),
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    GroupOperationCase {
        name: "left operand with a non-canonical field encoding",
        left: hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        right: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    GroupOperationCase {
        name: "right operand with a negative field element",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        expected: None,
    },
    GroupOperationCase {
        name: "left operand with a non-square x^2",
        left: hex!("26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371"),
        right: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
    GroupOperationCase {
        name: "right operand with the high bit set",
        left: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        right: hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2df6"),
        expected: None,
    },
    GroupOperationCase {
        name: "left operand is the Edwards basepoint encoding",
        left: hex!("5866666666666666666666666666666666666666666666666666666666666666"),
        right: hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        expected: None,
    },
];
