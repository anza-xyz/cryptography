use {super::MultiscalarMultiplicationCase, hex_literal::hex};

pub const EDWARDS_MULTISCALAR_MULTIPLICATION_CASES: &[MultiscalarMultiplicationCase] = &[
    MultiscalarMultiplicationCase {
        name: "no terms",
        scalars: &[],
        points: &[],
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "one term",
        scalars: &[hex!(
            "d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"
        )],
        points: &[hex!(
            "8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"
        )],
        expected: Some(hex!(
            "84a05ed338760e382e52d6d4502f6888b19fca916c813656a962a05ca594c532"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "two terms",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        ],
        expected: Some(hex!(
            "e1de1d66c2f733c2edfddbf5cf4f36ac2c70141bddd8db183fe3725a1d7e449a"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "three terms with a zero scalar",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0000000000000000000000000000000000000000000000000000000000000000"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("5866666666666666666666666666666666666666666666666666666666666666"),
            hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        ],
        expected: Some(hex!(
            "e1de1d66c2f733c2edfddbf5cf4f36ac2c70141bddd8db183fe3725a1d7e449a"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "two terms that cancel",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("1856461453834b33ab10a5019d61b5309493df8b9a8c8bdf8c9c9e939e8ddf0e"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
        ],
        expected: Some(hex!(
            "0100000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "term with a point of order 8",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
        ],
        expected: Some(hex!(
            "a06f3e2c104395a30cc6e3846433a71681dc90616b058774ab17701a1009e0cf"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "term with a point with a torsion component",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("22cacfbbf3985a2527ed452ee9fb70cff1f18b7c2fce4f17356ae861035b010c"),
        ],
        expected: Some(hex!(
            "1ab8647803d8fbebd403ffb7a9452cd396e0b9665b2698ea112a25136abcf779"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "terms with non-canonical points",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        ],
        expected: Some(hex!(
            "635a721b7cfea839db37eb93c08db38fec43ae56184968f11f800196a6310227"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "term with the identity with the sign bit set",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        ],
        expected: Some(hex!(
            "84a05ed338760e382e52d6d4502f6888b19fca916c813656a962a05ca594c532"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "scalar l in the first term",
        scalars: &[
            hex!("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "scalar with the high bit set in the last term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "point not on the curve in the first term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("0200000000000000000000000000000000000000000000000000000000000000"),
            hex!("202db0249c71fb57b8c7d3a4fe3dd0e80a7e3ec9eaf4838486b7c45619fb13ed"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "point not on the curve in the last term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "zero scalar with a point not on the curve",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        ],
        points: &[
            hex!("8138768bc192f54bf2714c48c0ebb962e68afc8664e14589e65ea867a3ccf4ff"),
            hex!("0200000000000000000000000000000000000000000000000000000000000000"),
        ],
        expected: None,
    },
];

pub const RISTRETTO_MULTISCALAR_MULTIPLICATION_CASES: &[MultiscalarMultiplicationCase] = &[
    MultiscalarMultiplicationCase {
        name: "no terms",
        scalars: &[],
        points: &[],
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "one term",
        scalars: &[hex!(
            "d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"
        )],
        points: &[hex!(
            "b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"
        )],
        expected: Some(hex!(
            "567c776853e603d338495c9b5a9388e67bc8c731d66296fac096d6d9c1780326"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "two terms",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        ],
        expected: Some(hex!(
            "6a6471e5bb0d4f2c557ee94010c12320e372834c13c6ea0e2ff47f9d9c17bf4b"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "three terms with a zero scalar",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0000000000000000000000000000000000000000000000000000000000000000"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
            hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        ],
        expected: Some(hex!(
            "6a6471e5bb0d4f2c557ee94010c12320e372834c13c6ea0e2ff47f9d9c17bf4b"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "two terms that cancel",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("1856461453834b33ab10a5019d61b5309493df8b9a8c8bdf8c9c9e939e8ddf0e"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
        ],
        expected: Some(hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )),
    },
    MultiscalarMultiplicationCase {
        name: "scalar l in the first term",
        scalars: &[
            hex!("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "scalar with the high bit set in the last term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0100000000000000000000000000000000000000000000000000000000000080"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "point with a non-canonical field encoding in the first term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
            hex!("22bd682d5c7d186d0c613319b4590b112606dbd6a9c352b807ce8553cabfc33b"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "point with a negative field element in the last term",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722002"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("0100000000000000000000000000000000000000000000000000000000000000"),
        ],
        expected: None,
    },
    MultiscalarMultiplicationCase {
        name: "zero scalar with a point with a non-square x^2",
        scalars: &[
            hex!("d57daf48c7dfc6242b8c52a1419829e46b6c2074657374207363616c61722001"),
            hex!("0000000000000000000000000000000000000000000000000000000000000000"),
        ],
        points: &[
            hex!("b84932060662e73797faefbd3ce0ec3ceb735013c5cd3b7538ed9b345a46c77a"),
            hex!("26948d35ca62e643e26a83177332e6b6afeb9d08e4268b650f1f5bbd8d81d371"),
        ],
        expected: None,
    },
];
