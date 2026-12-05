//! X.509 certificate chains for Standard RDP Security (MS-RDPBCGR 5.3.3.2, MS-RDPELE 2.2.1.4.2).
//! Vector provenance:
//!
//! * REAL: every certificate below was produced by the Python `cryptography` package (46.x), except
//!   `LEAF_SHA1`, which `cryptography` refuses to sign and which was signed by the OpenSSL command
//!   line (`openssl x509 -req -sha1`). Only public certificates are embedded; no private key is
//!   kept anywhere in the repository. The expected outcomes of the validation tests were
//!   cross-checked with `openssl verify -attime` on the same certificates (the table is in
//!   `docs/notes/x509.md`); where this crate is stricter or more limited than OpenSSL the test says
//!   so (3072-bit root: `UnsupportedKey`).
//! * DERIVED: the PKCS#1 v1.5 padding was re-computed in Python with `pow` and the `DigestInfo` prefixes
//!   copied from RFC 8017 9.2 note 1 for the SHA-1 and SHA-256 certificates; the unix times were
//!   computed with Python `datetime`.
//! * No MS-RDPBCGR or MS-RDPELE document publishes an X.509 chain dump, so the container tests
//!   build the octets from the layout of MS-RDPELE 2.2.1.4.2 and 2.2.1.4.2.1 and are *not* a
//!   published vector. Whether a real server places the padding inside `serverCertLen` is unverified.

use rdpkit::Error;
use rdpkit::x509::{
    BasicConstraints, Certificate, ChainError, ChainReport, KU_DIGITAL_SIGNATURE, KU_KEY_CERT_SIGN,
    KU_KEY_ENCIPHERMENT, MAX_CERTIFICATE_LEN, NameMatching, ServerCertificateChain,
    SignatureAlgorithm, Time, ValidationError, ValidationOptions, validate_chain,
    validate_chain_with,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

const ROOT: &str = concat!(
    "308201ee30820157a003020102020203e9300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f",
    "6f7430819f300d06092a864886f70d010101050003818d0030818902818100b8636525a703e2d86d917c456449e5c3a70936",
    "0c46eb96ed2899d78acfdcd009ccae9d76fff3edfde27d8e47be2750c9121c64a83b2d8433dbecbbb8b13ada19be5d35aa2e",
    "4103a0228d6c98cd52df65cb1239d510374249174203574272298bbfc41480661c264f346d79365b346e161870cbac62b691",
    "5b7010e5f516eb03030203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404030201",
    "06300d06092a864886f70d01010b050003818100a4e67fbae7f02fb475f6693266ec8910b9502a0b7923f9593aef13021206",
    "a4e26c7887f0016ec991d34d68b5c6cbff1df4c8da651404e603890d75637e42e085fa71b237b9ac0fa5392ca5eca115a06f",
    "ecc8305ab64651e2d7fd107ea0b61137eabf8dcd76a982a24dae4f8967b5fd0a7c5fef860cce0eb6075b4033201a79ac"
);

const INTER: &str = concat!(
    "308201f930820162a003020102020203ea300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3331303130",
    "313030303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c115465737420496e",
    "7465726d65646961746530819f300d06092a864886f70d010101050003818d0030818902818100dc42e5f3cf0c15d66384b6",
    "d72155b6cc09f75df67469b80d1bf960e227942b55dedd2538cc273bc84afc35d90b1203949d1d4b52d559a49bb284a63114",
    "a4e2978e683e55ca648df0350549e5fc1f21deafd6b2866428cf82928e7adac3c0e6825d245c52604cd10e32d3557a8fd02a",
    "776b5d9cf66bf12c7d140e64237ae0748b0203010001a326302430120603551d130101ff040830060101ff020101300e0603",
    "551d0f0101ff040403020106300d06092a864886f70d01010b0500038181004ee322a29f916d8b7bee24ba6292d2b7fbae8e",
    "49107f08da8235cba7e95a4b2be0c0cf91c9eda298d313064ba6012948d84950aedb0147d7febae37852dfc78c429e064896",
    "3863ca54dd0f3d19ba29b98093c13a9de9d45ed3fa5ca5b669a21d140d39fa377fbdfac31648596120b92897bceb34d40a43",
    "aba4d7216e69d29870"
);

const LEAF: &str = concat!(
    "308202323082019ba003020102020203eb300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b69",
    "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323630363031303030303030",
    "5a170d3237303630313030303030305a303131143012060355040a0c0b7264706b697420746573743119301706035504030c",
    "107264702e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c9637b6e",
    "42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15",
    "dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448",
    "c4b7efeaed577a54343a6cb94a301f61f0421564c85d18310203010001a3583056300c0603551d130101ff04023000300e06",
    "03551d0f0101ff0404030205a030130603551d25040c300a06082b0601050507030130210603551d11041a30188210726470",
    "2e6578616d706c652e746573748704c0000207300d06092a864886f70d01010b05000381810096410fdcf600ad0eacafffc5",
    "59dbc2b01144f005e82cd5c08772a981274f4c6cf749c1d58aad25ed97be3a75ac2050435a7dd94259468826067e67705a69",
    "8e1a0e87d04cd971b2344595420b2c67946997b8686e0cd43667e8e06afcc46d451b7690f28c5c41c5e2f35c224ab276b726",
    "e41d044f7946eb2c55e93c2b10574c2d"
);

const LEAF_SHA1: &str = concat!(
    "3082027f308201e8a00302010202021092300d06092a864886f70d0101050500303231143012060355040a0c0b7264706b69",
    "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323631323033303533393239",
    "5a170d3335303231393035333932395a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c",
    "11736861312e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c19f5e",
    "82ff9b877c1dd378bde661b4346209272a54aa4a3fe83e113f7dc59a26c8838de675460e6556150d330d1680d51fcee2d51d",
    "648d7eb013ac7914fad70dd8c398c2453c235de6fc9c848cfbf1db0085aff6a6360395d6cd21f44f1b60c9b285c4d4e5774c",
    "d830fe68d0cd5502dff16131fb239fa4c557a00361276203650203010001a381a33081a0300e0603551d0f0101ff04040302",
    "05a030130603551d25040c300a06082b06010505070301301b0603551d110414301282107264702e6578616d706c652e7465",
    "7374301d0603551d0e04160414d6987311a23d0eb32c031e73ce120064857dc1c2303d0603551d2304363034a12ea42c302a",
    "31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f6f74820203ea300d0609",
    "2a864886f70d0101050500038181008509c64598a6b25e7924da314ee8e1290e981414b695df840c1aa6e8e0c45f3d7a7fe4",
    "550f7fc8d2379b94ae6e5b752e5177de654fb082720947190b87c6a3fc20dfcc354e6185ec0fbb837096ea2583277f38d47c",
    "3f99f27be636ea1a2a8e9f71be705d9412fa980fc758a8674156ed1b25bc65c90b47324b08e9e9eaa57755"
);

const LEAF_BELOW_LEAF: &str = concat!(
    "3082021f30820188a003020102020203ec300d06092a864886f70d01010b0500303131143012060355040a0c0b7264706b69",
    "7420746573743119301706035504030c107264702e6578616d706c652e74657374301e170d3236303630313030303030305a",
    "170d3237303630313030303030305a302d31143012060355040a0c0b7264706b697420746573743115301306035504030c0c",
    "62656c6f772d612d6c65616630819f300d06092a864886f70d010101050003818d0030818902818100c9a2d4bf355ab1a7e4",
    "c6e8a1736ed7ef9e8dff01462869f5360a2349ae2e15eb2f0b9dc0fd3838d7f36248d4c47aeb0bf1dac925588c97b1d97ee1",
    "21e4c251e6f8e17b067f93363d8769b5ea3246c6c21ee10d8a8a9a34a385904cc7212c27a645f51822849caf666278a83e92",
    "ff849950190741030c10992e0a4158d0e39b3b0203010001a34a3048300e0603551d0f0101ff0404030205a030130603551d",
    "25040c300a06082b0601050507030130210603551d11041a301882107264702e6578616d706c652e746573748704c0000207",
    "300d06092a864886f70d01010b0500038181002597775bf1fb3bb1a6885ba4af0fba5dc1eb9247980f6f6e3b08fc0cc6c873",
    "68d24170e70f2bb2377b328c1229b49a5c5131021a444cfa1ba47818b271a13b18c768820c55f849fd108b49bc7d747a7d41",
    "594be39332311219c1c282b4c65a37f0e78fcebd9df804c3ccbd40b74acc3f8134f141f329774dd76ffb579bd5d479"
);

const INTER_P0: &str = concat!(
    "308201f730820160a003020102020203ed300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3331303130",
    "313030303030305a303031143012060355040a0c0b7264706b697420746573743118301606035504030c0f496e7465726d65",
    "646961746520503030819f300d06092a864886f70d010101050003818d003081890281810099a51d2fd0de687230e220ac5c",
    "7d8dac235e2aae51ff59bbf25ffddfb6402512f9c7d3e3b0d51e9f3f2654d7402809e506c31fc9f108a3ec6c25c3fc6a9669",
    "f7039a48423853a206aad9fe2ea8901b29f9ee5cc0f961010abd394eedcafce057e6e8236261ea0f64a74340c76b67739df5",
    "59f2dd4b7f313bc3cb3d1e91fe44d50203010001a326302430120603551d130101ff040830060101ff020100300e0603551d",
    "0f0101ff040403020106300d06092a864886f70d01010b05000381810003bb0b1d70cbe75cbce1b383f8d018646caf274659",
    "11434339051df0b96393a3693841768e2d23bdab96a4f5e247fb94212d4e845b1707715c9080cd4c5a3f90389c564c33c065",
    "9dcf9f773b6032ae150af3459778f41349e2e78204f172b8aef9723f1ababdc1ae463554bad307ff8e68e6acbd7045814ef6",
    "6dd03145d7716a"
);

const SUB_CA: &str = concat!(
    "308201f13082015aa003020102020203ee300d06092a864886f70d01010b0500303031143012060355040a0c0b7264706b69",
    "7420746573743118301606035504030c0f496e7465726d656469617465205030301e170d3236303130313030303030305a17",
    "0d3331303130313030303030305a302731143012060355040a0c0b7264706b69742074657374310f300d06035504030c0653",
    "756220434130819f300d06092a864886f70d010101050003818d0030818902818100c985ee99639cd96cd95a1a36ec1cb82c",
    "b52779018b8b49d75fe6225b3c14b007b6a69ee823143c956362ba449977ea4baa0503b8779893fb44891162c9defc2832ec",
    "fba9a184fc0b94ca507b95a25f11ccd0ae94bae113e369718b059e9a1c57926487fb1799447602608da7c0d8fede3a3ea483",
    "c83d1cd6195701c28e41d5750203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404",
    "03020106300d06092a864886f70d01010b0500038181005a8c03c8d5ee83c6a4c2203bcbe2993d58fa823ba7bbc6cb49d28c",
    "41149aa47f69fa12f68e1521e71edc32a9b95465d58f1cdb1dfe8eacf2ec754efa927e5e26545f722a0e9a41bb3660be0c9b",
    "47d51f748f5e7edd2bc8d9d9dbeaded204209eb66d9926530bc7a47a143c30d97b9cbf1ae31c44d001f4504a4982109ab124",
    "5b"
);

const LEAF_DEEP: &str = concat!(
    "3082021a30820183a003020102020203ef300d06092a864886f70d01010b0500302731143012060355040a0c0b7264706b69",
    "742074657374310f300d06035504030c06537562204341301e170d3236303630313030303030305a170d3237303630313030",
    "303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c11646565702e6578616d70",
    "6c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c94ea70b3141b5822bc5547a74bd",
    "007f3c47fd4470c630a9ed0c61054eccd34b911f688102715fa74da345c1a73fb0ed0268abb03992c8bca92dfe99a14b6a62",
    "9564b4f9d3d7344625a6f37b60ef1ef8a6c3e29303f2152c92b28b1deea17b3a7f2fe4f43d4890f623cd7cc13aaa4a534a81",
    "b55396273f71060158d5add1a2db0203010001a34a3048300e0603551d0f0101ff0404030205a030130603551d25040c300a",
    "06082b0601050507030130210603551d11041a301882107264702e6578616d706c652e746573748704c0000207300d06092a",
    "864886f70d01010b05000381810038aa8a16392f799755770db190bcb8e795edec78695f49b925e1b8f262f1fcf5729abcb9",
    "dea957ebf4548a00c3b39592469f2506edae8b714a1a1f5354ce436540391f9778a5480b940d1d94e8b79b68ce5acba526d6",
    "8f78dd7c02398585c3e1e54d4701c1b1714e7ef60739fd7afd73a9daeb9081e2a7ab1c78d7f0effc7b49"
);

const ROGUE_ROOT: &str = concat!(
    "308201ee30820157a003020102020203f0300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f",
    "6f7430819f300d06092a864886f70d010101050003818d0030818902818100adbe897c18af8eb7e30eb7d91299bf6484d4d7",
    "922debcf8e51337160fcebfcb7d4ec0c4a75e003c647ef066607c528c0f2bc0e21790819b91cd3c8f8b0fe15b4d10362743f",
    "f252e187a181c29c28a3f8b95fa53e97debfdb6836af469d581a52d8425ec87b54285bc47850e47955a944672f192371bd3d",
    "8be54a6880f875d8610203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404030201",
    "06300d06092a864886f70d01010b050003818100742d54232879ce26da04e2fd6ec6a1ef939833f6c6f37e3e4a1432bc4f8d",
    "b983caf19c45772dd931044485d36feb71543d162e9b1878efb3c95093b1563261c399481e92c0f67b6ab49145e34b319e3b",
    "561dac07bda944d69f063f32f2c9f730e60a0e436cda3989cc98460c3247714df00c195581ae8b4daa3b64cfa520f76e"
);

const NO_BC: &str = concat!(
    "308201c53082012ea003020102020203f1300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302631143012060355040a0c0b7264706b69742074657374310e300c06035504030c054e6f2042433081",
    "9f300d06092a864886f70d010101050003818d0030818902818100bf19379cd4aafa9c4fb4362da51f6da16cdbde441e9e7a",
    "cfb15fc19bde1b51b4a2c08c863a912941edafcb020af91119e793d7293fc8a401f0aa4ac2c0a24c2fdd7205bb08df88dd7a",
    "f790fe145a44560fe7cb59668d16ca55425f7baec62dd9203ebc2acbf2ca9f12bf8b593a9d5abb61eff13984445d6976049e",
    "94f26b5c190203010001300d06092a864886f70d01010b0500038181004d3d3530df6a9b0776c54bf98e787dbf4545b553e7",
    "db5346147cad422a16b4e2c7262aaa97ce488116f0c1ccba5665385f0aebd5968a50a697c6856866656497a25dfeffd3e3bf",
    "8f90ab6132e0ab31047588250379cb17357bb7bb80ae12fdf6ab07fbfd1ad19fd8800c5cbfc8cc923f906142bb072e04fc5d",
    "746f80c6f645d1"
);

const LEAF_UNDER_NO_BC: &str = concat!(
    "3082021f30820188a003020102020203f2300d06092a864886f70d01010b0500302631143012060355040a0c0b7264706b69",
    "742074657374310e300c06035504030c054e6f204243301e170d3236303630313030303030305a170d323730363031303030",
    "3030305a303831143012060355040a0c0b7264706b697420746573743120301e06035504030c17756e6465722d6e6f62632e",
    "6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d00308189028181009f187a49774771f018",
    "8590c283c7af03786cb7832be0c4794506bf67df7af8d81204a2c987f3b4e258ffc80c01aee5af815bfb64ed71a29dc47cdd",
    "2f7fd30f5b4986a11e8df6a22a85ed418bcfc99344b1b15747e0b7b6cb812373aec017e449638058456ec3c54553e36bec8f",
    "df543660aacf731085a09b4c4d46cec67f91d30203010001a34a3048300e0603551d0f0101ff0404030205a030130603551d",
    "25040c300a06082b0601050507030130210603551d11041a301882107264702e6578616d706c652e746573748704c0000207",
    "300d06092a864886f70d01010b05000381810080b72f69d307c16947bf95261c2bca24ba2f07e929a2ee4eb4d4f39fcb7594",
    "cc16eaf46fab60f38a6f2aff4b412a35b4183d40d454248f0a433a5b2c887db32c93cb9bce1e3a7421afb78f8251792c2c7b",
    "fbf7a63934c9d778243d9db506a70ef75e77e4f18f913693b06ee24bbfc18ffc02832b590a034cf9286b927bd085a9"
);

const ROOT2048: &str = concat!(
    "308202f3308201dba003020102020203f3300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742032303438301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c09526f6f74203230",
    "343830820122300d06092a864886f70d01010105000382010f003082010a02820101009bdce1d4e50a65ad57dd3f914437a3",
    "2a97224b9d509573d9d93695c59870dd328d8d052f45c02bc393ec020ae17f941c4724bb80bd340fcd6b68ede5194591d371",
    "e9098c2df0a4210843639d7b32500502dce088480c4b3f8e7cc621d9d9afa2179287406d5b52a072c2e684d569a2670eaa43",
    "22fbdd550c10793469d2c3da679d9993fc79079b698f4c96b9493b33fb91fa5986a7cbbd72218f925257ae67036c56245ce8",
    "5d168800d79f8c1d0813b022dcd3eb4e18439f3f39083dcece39493b2deffa5830bb4d43830a629f433e711c07c84bf5eb1a",
    "bb6af6d06910fb80f5cdd4c9912a513fdfd9beb1cfcbcba53c029ff7e29adb9485ea5b631fc299ab9f0203010001a3233021",
    "300f0603551d130101ff040530030101ff300e0603551d0f0101ff040403020106300d06092a864886f70d01010b05000382",
    "0101001094d60efc120d82b9e14069de715d37711c3b9395f719bbc9f90bb7f3eaa76e05375445145ebfc4686477a8a81fc8",
    "38f3656aa79faf6dd598f77b9f18583cf50732ded39272b3392d2aec9ecd26e0fd7ad8dd8261f33f38568e37edd7af15379c",
    "3d0c57d69df8e0ab312a702a1a1c21c1c17adfa0d61fdc16552592c6adb28bae81fb9e7bded07ef8f15163990756be7541b1",
    "9e2418738f5ba811db7550ac5afbc4d48e6e8ee14220760d66d1b73037351718ae87ed2d4dbeb4c9e1818942d79d8b53822e",
    "be5d4d01ce52c92b38bfd5b9a7d866cdd2914a7657b012e4b92287328e385c2e881bcbd5562a3d59f724e087b728b7bd0d70",
    "d08ca3aae49cbcc4fa"
);

const LEAF2048: &str = concat!(
    "3082032130820209a003020102020203f4300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742032303438301e170d3236303630313030303030305a170d3237303630",
    "313030303030305a303131143012060355040a0c0b7264706b697420746573743119301706035504030c106269672e657861",
    "6d706c652e7465737430820122300d06092a864886f70d01010105000382010f003082010a0282010100b81b0e57c1778bad",
    "afde8b2b8d546808e7239f7d13487c9102d6e584dfcd7986646150c6aa396a0aa30e781bf524f5b4ff7533223fc86a5956ec",
    "74420a59a78820fab6fa3460eb11d1e025224bed6251274f4d3551e68b645e49955300b25e56878e7920d6a4e9e3bd350c61",
    "b2450e0611dc663f626db6d8fc7a8fd6e1571845ce58e8969da4e747bd831d7067347fcaaefcd4305e413333ae264b8396fb",
    "776bc09e74de1fe67650f84e3e17a450a43233fbb691bf2ae57baa851c5a28a05b34e231b717c5911ad91d84b099941e060d",
    "4d2f7e4e867d3d0b44910d738e5b41ed0e4f5d30fc08ad2357f9d253bbd064fe760005e62ab4613b58186f42949516a30203",
    "010001a34a3048300e0603551d0f0101ff0404030205a030130603551d25040c300a06082b0601050507030130210603551d",
    "11041a301882107264702e6578616d706c652e746573748704c0000207300d06092a864886f70d01010b050003820101003c",
    "422520b92aa1f2affd6fac02ce7fa221fbf137edc259df4b3cceef38dae75d7148e3ca26613dc4a53e52076d0fbdbd78c484",
    "c41acd7d9d02780bdb37a528d60673d4ea469d05d638efb3d5da59870816f845d63cda168d71440d56b1b747fc91cf917e43",
    "85fd9473d0390e5c0191a07d26604459576d0df0aaa148d7e2a20a18b44114e087927737e61dda37a4bb08cfa20dd3d64b94",
    "e6681c9a1f9072b7fffd60c50ea853f764d5ec99c2528a6970dbc00db5fcc6a5539b11a34ced5e1629e68c94bbdbbf69bbe7",
    "5b1327191e28dc4fff63cebed103f9e3d3c282209d1f9fbaa93789a266f9ccd2a536e1014dcb7206a02fafd4967958e3f8cc",
    "0710834844"
);

const ROOT3072: &str = concat!(
    "308203f33082025ba003020102020203f5300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742033303732301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c09526f6f74203330",
    "3732308201a2300d06092a864886f70d01010105000382018f003082018a0282018100d0c1dcfd658569e006ccf0777fda95",
    "a0683cf052311d851d64d6eaa9326b339f2068f6540e88e7f35c51adbf8db415140ca44532c727d70c831ac4b5dacb392fee",
    "7f1ad34c2f3c2316b35134075af5a5aba008045782cd9b6a113c7e50da3bc8a140a319c058a48468c6289d8e51e44c1be4d1",
    "58ba41b8bd8ee40cac16c324262729774604ef8a8edc2975599cd5b174228f42b3b980a6f94baedfd15abf3c44efd6fe2f12",
    "16bdd034d93370277fec24f128c73f5c77f662e1b72ec1ac40a14cfe40e7104c23c38e2e295af741df867f281034555017a3",
    "9899c16f9b235e5d7d7ff0f2808e95e00c1e3f9c4c937ef33a9cc7f32022b23f0057771aba38246393fba2d685c133584aec",
    "8cad4f3102843b82c71556d00c619916b64877179780b193d0edcd59a326ef75280488a3d6a34a380115ab5dc2b32a111f5f",
    "a5d7441b706d4cc463c2002f57ad73e152bf45e6ad153d86771de574aeee00ed73d9f3e31c5fb2882188b995590a4b2ec829",
    "0f308c8896576a336277b8516653d3cba0b7c50203010001a3233021300f0603551d130101ff040530030101ff300e060355",
    "1d0f0101ff040403020106300d06092a864886f70d01010b0500038201810070f5dbd604ae4b3c91587a19190f91e0b8450d",
    "4fb1f804d65afce72c271a097111f1887b774687e72fc2343e253cc17422d99c5f58decbf8e838a60c2cd43279758cef398e",
    "ff4d40a2f6338735fc1287abdf5ec77156628c654a4ae7503b5d80693d735273a8bf3a2eba078d6e371421b78f9a68d43617",
    "e0502b65a23ebe68b4d5b66cc6b5b8497e2042a16fd022a416fb73889716a565874e0bc980f847ae679e2e23c84d71c836ab",
    "99a4289b28dd5815f1edffa47ed53f07d520e40f03ec3032af9a9bf6feaa3758b60f5daa78e6e7622c897d2b44b5cd928556",
    "37827bf8628d8c118c78f528eecc08ef47494d4d2e07d9023a45ae2818af6db21ce09b9c544c5a6a5190e4c1af0874bdcbd6",
    "462286381997daa34c7ac56a86281676c6274dd6df8b098d4d3b8d74056fa6fe6b33268229e4189aedd7a93c22d4e4adf8b1",
    "d658c672f625a99e8a9e2589fce39180c232305f02c56881c54bca8b182a71fb2411e0cdb1880970f0d030adbbce5e98db47",
    "415ef717830bcb90e7aeedab03d8b3"
);

const LEAF_UNDER_3072: &str = concat!(
    "308203233082018ba003020102020203f6300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742033303732301e170d3236303630313030303030305a170d3237303630",
    "313030303030305a303731143012060355040a0c0b7264706b69742074657374311f301d06035504030c16756e6465723330",
    "37322e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100bb8c91003450",
    "198ced96b850f17a5c0f787ea3fa83a58df1a68c2cd750b8ef58a05ca57395ed84181d53c8fcb7c5f54284c6c6f21cd2fadf",
    "bbef695b568a446669acce410586e6a78b0069a072751926f0a177baa2ad9a981c5e3fed26f3090bf71fe9d83deb4f501b8e",
    "e0e0763ae2532d27c807750bef018dca7b638be583270203010001a34a3048300e0603551d0f0101ff0404030205a0301306",
    "03551d25040c300a06082b0601050507030130210603551d11041a301882107264702e6578616d706c652e746573748704c0",
    "000207300d06092a864886f70d01010b0500038201810007237dda14a0698d508873aa7e00086004d23588bf251b8d892125",
    "31cf82383884996e837e1fe19155a74b9270824829f364871baece8cd52159fa5e6fa85412917cf8db9ed1dcf14b99a8a671",
    "06a307cabd6c2e46494d9b46379547e19b583de2496f43a5d50fb3fbcc2c526772362419ae7acbd7bf5ed0a882ee783610c5",
    "78ad73b565dba287a25b6a7713d504713a805d5e45c14866e938fa65c42b8ea87bc02e829d4337d0b25197268ee55350657a",
    "d98c132341f084754e86f7105a16076d7b04e1096988140098f45341220f9b9eb3728ae999f4d2235bec4b57573621337324",
    "d74687c044226b2069026d1cea90e1855b9780b22d4ba22f4ce3ab5fb6e6567683a50d952423b6e7b40ed0587aaa02aa7363",
    "546c2c74d319c95544a6d82f132a2b61bf296b399220227c2c291bfd4c57fb33d1bc5a114d7dff92c9e4c4c2f864dd7270a6",
    "e3e68e0ceefa97ee5c415ba60f0ea82750c7cd56061e6ddf6a4bfa0ea193c67c2309dd3d819e4cddca004a0526bb63713e3d",
    "92e96e587d132e"
);

const LEAF_CRIT: &str = concat!(
    "308201f030820159a00302010202014d300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b6974",
    "2074657374311a301806035504030c115465737420496e7465726d656469617465301e170d3236303630313030303030305a",
    "170d3237303630313030303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c11",
    "637269742e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c94ea70b",
    "3141b5822bc5547a74bd007f3c47fd4470c630a9ed0c61054eccd34b911f688102715fa74da345c1a73fb0ed0268abb03992",
    "c8bca92dfe99a14b6a629564b4f9d3d7344625a6f37b60ef1ef8a6c3e29303f2152c92b28b1deea17b3a7f2fe4f43d4890f6",
    "23cd7cc13aaa4a534a81b55396273f71060158d5add1a2db0203010001a3163014301206092b06010401868d1f010101ff04",
    "020500300d06092a864886f70d01010b050003818100707d8a26c49ccbbba59880fab83f9614489e1238782750b8809c6c0e",
    "0d143609f52d3e294af80aa335f366ac4ec72da00f2244d4e162488cb014239792e47c7cd372c1c35b450aab74b301a7a815",
    "4a596f6a809d703ec265f2998dddc245bc0b612d3f7c802c709f41c9b363e657b01219dcab2e1e8a4450248bf6e0c546b59c"
);

const LEAF_MODULUS_BE: &str = "c9637b6e42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448c4b7efeaed577a54343a6cb94a301f61f0421564c85d1831";

/// (year, month, day, hour, minute, second, unix seconds) from Python `datetime`.
const UNIX_PAIRS: [(u16, u8, u8, u8, u8, u8, i64); 8] = [
    (1970, 1, 1, 0, 0, 0, 0),
    (1999, 12, 31, 23, 59, 59, 946_684_799),
    (2000, 2, 29, 12, 0, 0, 951_825_600),
    (2026, 12, 2, 12, 34, 56, 1_796_214_896),
    (2049, 12, 31, 23, 59, 59, 2_524_607_999),
    (2050, 1, 1, 0, 0, 0, 2_524_608_000),
    (9999, 12, 31, 23, 59, 59, 253_402_300_799),
    (1950, 1, 1, 0, 0, 0, -631_152_000),
];

const T_2026_12_02: i64 = 1_796_169_600;
const T_2026_03_01: i64 = 1_772_323_200;
const T_2027_01_01: i64 = 1_798_761_600;
const T_2027_07_01: i64 = 1_814_400_000;
const T_2032_01_01: i64 = 1_956_528_000;
const T_2031_01_01: i64 = 1_924_992_000;

fn run(chain: &[&str], anchors: &[&str], now: i64) -> Result<ChainReport, ChainError> {
    let chain: Vec<Vec<u8>> = chain.iter().map(|h| hex(h)).collect();
    let anchors: Vec<Vec<u8>> = anchors.iter().map(|h| hex(h)).collect();
    let c: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let a: Vec<&[u8]> = anchors.iter().map(Vec::as_slice).collect();
    validate_chain(&c, &a, now)
}

fn offset_of(whole: &[u8], part: &[u8]) -> usize {
    part.as_ptr() as usize - whole.as_ptr() as usize
}

/// The octets of a `SERVER_CERTIFICATE` with `certChainVersion` `version`, built by hand from the
/// layout of MS-RDPBCGR 2.2.1.4.3.1 and MS-RDPELE 2.2.1.4.2 / 2.2.1.4.2.1.
fn container(dw_version: u32, certs: &[Vec<u8>], padding: usize) -> Vec<u8> {
    let mut v = dw_version.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(certs.len()).unwrap().to_le_bytes());
    for c in certs {
        v.extend_from_slice(&u32::try_from(c.len()).unwrap().to_le_bytes());
        v.extend_from_slice(c);
    }
    v.resize(v.len() + padding, 0);
    v
}

// ---------------------------------------------------------------------------------------------
// The container
// ---------------------------------------------------------------------------------------------

#[test]
fn container_parses_what_the_layout_says_and_round_trips() {
    let certs = vec![hex(ROOT), hex(INTER), hex(LEAF)];
    let wire = container(2, &certs, 8 + 4 * 3);
    let chain = ServerCertificateChain::parse(&wire).unwrap();
    assert!(!chain.temporary);
    assert_eq!(chain.certificates(), certs.as_slice());
    assert_eq!(chain.server_certificate(), certs[2].as_slice());
    assert_eq!(chain.encode().unwrap(), wire);

    // The `t` bit is bit 31 of `dwVersion`.
    let temp = container(2 | 0x8000_0000, &certs, 20);
    let c2 = ServerCertificateChain::parse(&temp).unwrap();
    assert!(c2.temporary);
    assert_eq!(c2.encode().unwrap(), temp);

    // No padding at all is accepted and re-encoded with it.
    let bare = container(2, &certs, 0);
    let c3 = ServerCertificateChain::parse(&bare).unwrap();
    assert_eq!(c3.certificates(), certs.as_slice());
    assert_eq!(c3.encode().unwrap(), wire);

    let built = ServerCertificateChain::new(false, certs).unwrap();
    assert_eq!(built, chain);
}

#[test]
fn container_rejects_what_it_must() {
    let certs = vec![hex(ROOT), hex(LEAF)];
    // Version 1 is the proprietary certificate, anything else is unknown.
    assert_eq!(
        ServerCertificateChain::parse(&container(1, &certs, 16)),
        Err(Error::Unsupported("proprietary certificate"))
    );
    assert!(matches!(
        ServerCertificateChain::parse(&container(3, &certs, 16)),
        Err(Error::Invalid(_))
    ));
    // NumCertBlobs below 2 and above 200 (MS-RDPELE 2.2.1.4.2).
    let one = container(2, &certs[..1], 12);
    assert!(matches!(
        ServerCertificateChain::parse(&one),
        Err(Error::Invalid(_))
    ));
    let mut many = 201u32.to_le_bytes().to_vec();
    many.splice(0..0, 2u32.to_le_bytes());
    assert!(matches!(
        ServerCertificateChain::parse(&many),
        Err(Error::Invalid(_))
    ));
    // Truncation anywhere is Truncated or Invalid, never a panic.
    let wire = container(2, &certs, 16);
    for n in 0..wire.len() - 16 {
        assert!(
            ServerCertificateChain::parse(&wire[..n]).is_err(),
            "prefix {n}"
        );
    }
    // Padding that is neither absent nor 8 + 4n octets.
    assert!(matches!(
        ServerCertificateChain::parse(&container(2, &certs, 15)),
        Err(Error::Invalid(_))
    ));
    // A zero cbCert, and a cbCert far beyond the buffer: no allocation, no panic.
    let mut zero = 2u32.to_le_bytes().to_vec();
    zero.extend_from_slice(&2u32.to_le_bytes());
    zero.extend_from_slice(&0u32.to_le_bytes());
    assert!(matches!(
        ServerCertificateChain::parse(&zero),
        Err(Error::Invalid(_))
    ));
    let mut huge = 2u32.to_le_bytes().to_vec();
    huge.extend_from_slice(&200u32.to_le_bytes());
    huge.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(ServerCertificateChain::parse(&huge), Err(Error::Truncated));
    // The constructor applies the same bounds.
    assert!(ServerCertificateChain::new(false, vec![hex(ROOT)]).is_err());
    assert!(ServerCertificateChain::new(false, vec![hex(ROOT), Vec::new()]).is_err());
    assert!(ServerCertificateChain::new(false, vec![hex(ROOT); 201]).is_err());
}

// ---------------------------------------------------------------------------------------------
// The certificate parser
// ---------------------------------------------------------------------------------------------

#[test]
fn unix_time_matches_python_datetime() {
    for (year, month, day, hour, minute, second, unix) in UNIX_PAIRS {
        let t = Time {
            year,
            month,
            day,
            hour,
            minute,
            second,
        };
        assert_eq!(t.to_unix(), unix, "{t}");
    }
}

#[test]
fn certificate_fields_of_a_real_root_and_leaf() {
    let root_der = hex(ROOT);
    let root = Certificate::parse(&root_der).unwrap();
    assert_eq!(root.version, 3);
    assert_eq!(root.serial, [0x03, 0xe9]);
    assert_eq!(root.issuer.summary(), "O=rdpkit test, CN=Test Root");
    assert!(root.is_self_issued());
    assert_eq!(root.not_before.to_string(), "2026-01-01T00:00:00Z");
    assert_eq!(root.not_after.to_string(), "2036-01-01T00:00:00Z");
    assert_eq!(
        root.signature_algorithm(),
        Some(SignatureAlgorithm::Sha256WithRsa)
    );
    assert_eq!(
        root.basic_constraints,
        Some(BasicConstraints {
            ca: true,
            path_len: None,
            critical: true
        })
    );
    assert_eq!(root.key_usage, Some(KU_KEY_CERT_SIGN | (1 << 6)));
    assert!(!root.unprocessed_critical);

    let inter_der = hex(INTER);
    let inter = Certificate::parse(&inter_der).unwrap();
    assert_eq!(inter.basic_constraints.unwrap().path_len, Some(1));
    assert_eq!(inter.issuer, root.subject);
    assert!(!inter.is_self_issued());

    let leaf_der = hex(LEAF);
    let leaf = Certificate::parse(&leaf_der).unwrap();
    assert_eq!(leaf.subject.summary(), "O=rdpkit test, CN=rdp.example.test");
    assert_eq!(leaf.issuer, inter.subject);
    assert_eq!(leaf.serial, [0x03, 0xeb]);
    assert_eq!(leaf.not_before.to_string(), "2026-06-01T00:00:00Z");
    assert_eq!(leaf.not_after.to_string(), "2027-06-01T00:00:00Z");
    assert_eq!(
        leaf.key_usage,
        Some(KU_DIGITAL_SIGNATURE | KU_KEY_ENCIPHERMENT)
    );
    assert_eq!(
        leaf.basic_constraints,
        Some(BasicConstraints {
            ca: false,
            path_len: None,
            critical: true
        })
    );
    let eku = leaf.ext_key_usage.as_ref().unwrap();
    assert_eq!(eku.len(), 1);
    let san = leaf.subject_alt_names.as_ref().unwrap();
    assert_eq!(san.len(), 2);
    assert_eq!(
        (san[0].number, san[0].value),
        (2, b"rdp.example.test".as_slice())
    );
    assert_eq!(
        (san[1].number, san[1].value),
        (7, [192, 0, 2, 7].as_slice())
    );
    assert_eq!(
        leaf.tbs,
        &leaf_der[offset_of(&leaf_der, leaf.tbs)..][..leaf.tbs.len()]
    );

    // The RSA key: modulus and exponent as the generator printed them.
    let parts = leaf.rsa_key_parts().unwrap();
    assert_eq!(parts.modulus_be, hex(LEAF_MODULUS_BE));
    assert_eq!(parts.exponent_be, [0x01, 0x00, 0x01]);
    let key = leaf.public_key().unwrap();
    assert_eq!(key.bit_len(), 1024);
    assert_eq!(key.exponent(), 65537);
    let mut le = hex(LEAF_MODULUS_BE);
    le.reverse();
    assert_eq!(key.modulus(), le.as_slice());
}

#[test]
fn parser_is_strict_about_der() {
    let der = hex(ROOT);
    assert!(Certificate::parse(&der).is_ok());
    // Trailing octet.
    let mut t = der.clone();
    t.push(0);
    assert!(matches!(Certificate::parse(&t), Err(Error::Invalid(_))));
    // Long-form length with a leading zero octet (X.690 10.1): 30 82 01 ee -> 30 83 00 01 ee.
    assert_eq!(&der[..4], &[0x30, 0x82, 0x01, 0xee]);
    let mut nm = vec![0x30, 0x83, 0x00, 0x01, 0xee];
    nm.extend_from_slice(&der[4..]);
    assert!(matches!(Certificate::parse(&nm), Err(Error::Invalid(_))));
    // Indefinite length.
    let mut ind = vec![0x30, 0x80];
    ind.extend_from_slice(&der[4..]);
    ind.extend_from_slice(&[0, 0]);
    assert!(matches!(Certificate::parse(&ind), Err(Error::Invalid(_))));
    // Not a SEQUENCE.
    let mut wrong = der.clone();
    wrong[0] = 0x31;
    assert!(matches!(Certificate::parse(&wrong), Err(Error::Invalid(_))));
    // The inner and outer signature AlgorithmIdentifiers must be the same octets (4.1.2.3): turn the
    // last octet of the outer OID into sha1WithRSA's (…01 01 0b -> …01 01 05).
    let p = Certificate::parse(&der).unwrap();
    let o = offset_of(&der, p.signature_oid) + p.signature_oid.len() - 1;
    let mut diff = der.clone();
    assert_eq!(diff[o], 0x0b);
    diff[o] = 0x05; // `signature_oid` is the outer copy; the inner one inside tbs is untouched
    assert!(Certificate::parse(&diff).is_err());
    // Truncation at every length, and every single-octet corruption, is an error or a parse, never a
    // panic.
    for n in 0..der.len() {
        assert!(Certificate::parse(&der[..n]).is_err(), "prefix {n}");
    }
    for i in 0..der.len() {
        let mut m = der.clone();
        m[i] ^= 0xff;
        let _ = Certificate::parse(&m);
        m[i] ^= 0xff ^ 0x01;
        let _ = Certificate::parse(&m);
    }
}

// ---------------------------------------------------------------------------------------------
// Signatures and chains
// ---------------------------------------------------------------------------------------------

#[test]
fn signatures_verify_under_the_issuer_key_only() {
    let root_der = hex(ROOT);
    let inter_der = hex(INTER);
    let leaf_der = hex(LEAF);
    let sha1_der = hex(LEAF_SHA1);
    let root = Certificate::parse(&root_der).unwrap();
    let inter = Certificate::parse(&inter_der).unwrap();
    let leaf = Certificate::parse(&leaf_der).unwrap();
    let leaf1 = Certificate::parse(&sha1_der).unwrap();
    let root_key = root.public_key().unwrap();
    let inter_key = inter.public_key().unwrap();
    // Self-signature, one level down, and the SHA-1 certificate (signed by openssl).
    root.verify_signature(&root_key).unwrap();
    inter.verify_signature(&root_key).unwrap();
    leaf.verify_signature(&inter_key).unwrap();
    assert_eq!(
        leaf1.signature_algorithm(),
        Some(SignatureAlgorithm::Sha1WithRsa)
    );
    leaf1.verify_signature(&inter_key).unwrap();
    // The wrong key, and the right key on the wrong certificate.
    assert_eq!(
        leaf.verify_signature(&root_key),
        Err(Error::Invalid("signature"))
    );
    assert_eq!(
        leaf1.verify_signature(&root_key),
        Err(Error::Invalid("signature"))
    );
    assert!(root.verify_signature(&inter_key).is_err());
}

#[test]
fn validates_a_chain_the_way_openssl_does() {
    // `openssl verify -attime`: leaf OK at 2026-12-02, "not yet valid" at 2026-03-01 (leaf starts
    // 2026-06-01), "expired" at 2027-07-01 (leaf ends 2027-06-01) and at 2032-01-01 (the intermediate
    // ends 2031-01-01 too).
    let full = [ROOT, INTER, LEAF];
    assert_eq!(
        run(&full, &[ROOT], T_2026_12_02),
        Ok(ChainReport {
            anchor: 0,
            path_len: 3
        })
    );
    assert_eq!(
        run(&full, &[ROOT], T_2026_03_01),
        Err(ChainError::NotYetValid { index: 2 })
    );
    assert_eq!(
        run(&full, &[ROOT], T_2027_07_01),
        Err(ChainError::Expired { index: 2 })
    );
    assert_eq!(
        run(&full, &[ROOT], T_2032_01_01),
        Err(ChainError::Expired { index: 1 })
    );
    // Both ends of the validity period are inclusive (RFC 5280 4.1.2.5).
    let leaf_der = hex(LEAF);
    let leaf = Certificate::parse(&leaf_der).unwrap();
    assert!(run(&full, &[ROOT], leaf.not_before.to_unix()).is_ok());
    assert_eq!(
        run(&full, &[ROOT], leaf.not_before.to_unix() - 1),
        Err(ChainError::NotYetValid { index: 2 })
    );
    assert!(run(&full, &[ROOT], leaf.not_after.to_unix()).is_ok());
    assert_eq!(
        run(&full, &[ROOT], leaf.not_after.to_unix() + 1),
        Err(ChainError::Expired { index: 2 })
    );
    // The root left out of the chain (the anchor is found by the first certificate's issuer).
    assert_eq!(
        run(&[INTER, LEAF], &[ROOT], T_2026_12_02),
        Ok(ChainReport {
            anchor: 0,
            path_len: 3
        })
    );
    // An anchor of the same name but another key is tried and fails; the real one is found.
    assert_eq!(
        run(&[INTER, LEAF], &[ROGUE_ROOT, ROOT], T_2026_12_02),
        Ok(ChainReport {
            anchor: 1,
            path_len: 3
        })
    );
    // Only the rogue anchor: openssl says "certificate signature failure" at the intermediate.
    assert_eq!(
        run(&[INTER, LEAF], &[ROGUE_ROOT], T_2026_12_02),
        Err(ChainError::BadSignature { index: 1 })
    );
    // No anchor, an anchor of another name.
    assert_eq!(
        run(&full, &[], T_2026_12_02),
        Err(ChainError::UntrustedRoot)
    );
    assert_eq!(
        run(&full, &[ROOT2048], T_2026_12_02),
        Err(ChainError::UntrustedRoot)
    );
    // SHA-1 (signed by the openssl CLI, valid from its creation day: use 2027-01-01).
    assert!(run(&[ROOT, INTER, LEAF_SHA1], &[ROOT], T_2027_01_01).is_ok());
    // A 2048-bit root and leaf.
    assert_eq!(
        run(&[ROOT2048, LEAF2048], &[ROOT2048], T_2026_12_02),
        Ok(ChainReport {
            anchor: 0,
            path_len: 2
        })
    );
    // A pinned leaf: the chain is the anchor.
    assert_eq!(
        run(&[LEAF], &[LEAF], T_2026_12_02),
        Ok(ChainReport {
            anchor: 0,
            path_len: 1
        })
    );
    assert_eq!(run(&[], &[ROOT], T_2026_12_02), Err(ChainError::EmptyChain));
}

#[test]
fn constraints_are_enforced_like_openssl() {
    // A leaf (cA false) issuing a certificate: openssl "invalid CA certificate".
    assert_eq!(
        run(&[ROOT, INTER, LEAF, LEAF_BELOW_LEAF], &[ROOT], T_2026_12_02),
        Err(ChainError::NotCa { index: 2 })
    );
    // A v3 certificate without basicConstraints issuing one: also "invalid CA certificate".
    assert_eq!(
        run(&[NO_BC, LEAF_UNDER_NO_BC], &[ROOT], T_2026_12_02),
        Err(ChainError::NotCa { index: 1 })
    );
    // pathLenConstraint 0 followed by a CA and a leaf: openssl "path length constraint exceeded".
    assert_eq!(
        run(&[INTER_P0, SUB_CA, LEAF_DEEP], &[ROOT], T_2026_12_02),
        Err(ChainError::PathLenExceeded { index: 1 })
    );
    // A critical extension that is not processed: openssl "unhandled critical extension".
    assert_eq!(
        run(&[INTER, LEAF_CRIT], &[ROOT], T_2026_12_02),
        Err(ChainError::UnsupportedCriticalExtension { index: 2 })
    );
}

#[test]
fn a_key_beyond_2048_bits_is_unsupported_not_forged() {
    // openssl accepts this chain; RsaPublicKey stops at 2048 bits, and the answer says why.
    assert_eq!(
        run(&[ROOT3072, LEAF_UNDER_3072], &[ROOT3072], T_2026_12_02),
        Err(ChainError::UnsupportedKey { index: 0 })
    );
    let der = hex(ROOT3072);
    let root = Certificate::parse(&der).unwrap();
    assert_eq!(root.rsa_key_parts().unwrap().modulus_be.len(), 384);
    assert!(matches!(root.public_key(), Err(Error::Unsupported(_))));
}

#[test]
fn tampered_certificates_are_rejected() {
    let leaf_der = hex(LEAF);
    let leaf = Certificate::parse(&leaf_der).unwrap();
    // A different serial number (inside tbsCertificate): the signature no longer covers it.
    let o = offset_of(&leaf_der, leaf.serial) + leaf.serial.len() - 1;
    let mut bad_tbs = leaf_der.clone();
    bad_tbs[o] ^= 0x01;
    let root = hex(ROOT);
    let inter = hex(INTER);
    let anchors: [&[u8]; 1] = [root.as_slice()];
    let good: [&[u8]; 3] = [&root, &inter, &leaf_der];
    assert!(validate_chain(&good, &anchors, T_2026_12_02).is_ok());
    let tampered: [&[u8]; 3] = [&root, &inter, &bad_tbs];
    assert_eq!(
        validate_chain(&tampered, &anchors, T_2026_12_02),
        Err(ChainError::BadSignature { index: 2 })
    );
    // A flipped bit in the signature value, wherever it falls.
    let so = offset_of(&leaf_der, leaf.signature_value);
    for i in [0, 1, 63, 127] {
        let mut m = leaf_der.clone();
        m[so + i] ^= 0x80;
        let t: [&[u8]; 3] = [&root, &inter, &m];
        assert_eq!(
            validate_chain(&t, &anchors, T_2026_12_02),
            Err(ChainError::BadSignature { index: 2 }),
            "signature octet {i}"
        );
    }
    // An intermediate tampered with breaks the leaf's issuer check or its own signature.
    let inter_c = Certificate::parse(&inter).unwrap();
    let io = offset_of(&inter, inter_c.serial) + inter_c.serial.len() - 1;
    let mut bad_inter = inter.clone();
    bad_inter[io] ^= 0x01;
    let t2: [&[u8]; 3] = [&root, &bad_inter, &leaf_der];
    assert_eq!(
        validate_chain(&t2, &anchors, T_2026_12_02),
        Err(ChainError::BadSignature { index: 1 })
    );
    // A chain certificate that does not parse is reported by its position in the chain.
    let cut = &leaf_der[..leaf_der.len() - 3];
    let t3: [&[u8]; 3] = [&root, &inter, cut];
    assert!(matches!(
        validate_chain(&t3, &anchors, T_2026_12_02),
        Err(ChainError::Parse { chain_index: 2, .. })
    ));
    // An anchor that does not parse is a caller error, not "untrusted".
    let junk = [0x30u8, 0x03, 0x01, 0x01, 0xff];
    let bad_anchor: [&[u8]; 1] = [&junk];
    assert!(matches!(
        validate_chain(&good, &bad_anchor, T_2026_12_02),
        Err(ChainError::AnchorParse { anchor: 0, .. })
    ));
}

#[test]
fn the_validated_server_key_feeds_the_client_random_encryption() {
    let certs = vec![hex(ROOT), hex(INTER), hex(LEAF)];
    let wire = container(2, &certs, 8 + 4 * 3);
    let chain = ServerCertificateChain::parse(&wire).unwrap();
    let anchor = hex(ROOT);
    let report = chain.validate(&[anchor.as_slice()], T_2026_12_02).unwrap();
    assert_eq!(report.path_len, 3);
    let key = chain.server_public_key().unwrap();
    assert_eq!(key.bit_len(), 1024);
    // MS-RDPBCGR 5.3.4.1: the ciphertext is a zeroed buffer of bitlen/8 + 8 octets.
    let ct = key.encrypt_client_random(&[0x42; 32]).unwrap();
    assert_eq!(ct.len(), 128 + 8);
    assert_eq!(
        chain.validate(&[], T_2026_12_02),
        Err(ChainError::UntrustedRoot)
    );
}

#[test]
fn error_text_does_not_carry_certificate_content() {
    let e = ChainError::BadSignature { index: 2 };
    assert_eq!(e.to_string(), "certificate 2: bad signature");
    assert_eq!(
        ChainError::UntrustedRoot.to_string(),
        "no trust anchor for the chain"
    );
}

// ---------------------------------------------------------------------------------------------
// Fifth review (I4, I5, I6, I7): options, the leaf key, name matching, parse limits
// ---------------------------------------------------------------------------------------------
//
// REAL, hand-built: the certificates below were assembled octet by octet by a Python script (a
// small DER writer; v1 certificates, string types and exotic public keys are not something
// `cryptography` will emit) and signed with RSA-1024 keys from `cryptography` (PKCS#1 v1.5,
// SHA-256). Only public certificates are embedded; the keys were discarded.
//
//   ROOT_V1, LEAF_UNDER_V1       a version 1 self-signed root (no extensions), valid 2020-01-01 to
//                                2026-06-01, and a leaf it signed (2026-01-01 to 2030-01-01)
//   ROOT_BARE, LEAF_UNDER_BARE_ROOT a version 3 root without basicConstraints (keyUsage keyCertSign),
//                                valid 2026-01-01 to 2036-01-01, and a leaf
//   ROOT_C                       a normal root whose subject CN is a PrintableString, "Mixed Root"
//   LEAF_ISSUER_UTF8             issuer CN "Mixed Root" as a UTF8String
//   LEAF_ISSUER_FOLDED           issuer CN "  MIXED   root " as a PrintableString
//   LEAF_ISSUER_DIFFERENT        issuer CN "Mixed Rooz"
//   LEAF_ISSUER_SAME             issuer byte-identical to the root's subject
//   LEAF_NO_ENCIPHERMENT, LEAF_CLIENT_AUTH_ONLY, LEAF_NO_KU_NO_EKU, LEAF_ANY_EKU
//                                key usage and extended key usage variants
//   LEAF_EC_KEY, LEAF_RSA_TRAILING, LEAF_RSA_NEGATIVE, LEAF_RSA_PARAMS
//                                unusable leaf keys: an EC key, a trailing octet after the
//                                RSAPublicKey, a modulus whose INTEGER has its top bit set
//                                (negative), rsaEncryption with an OCTET STRING as parameters
//
// The expected outcomes are cross-checked against OpenSSL where a test says so.

const ROOT_V1: &str = concat!(
    "308201c53082012e020101300d06092a864886f70d01010b0500302b31173015060355040a130e7264706b69742072657669",
    "6577353110300e06035504031307563120526f6f74301e170d3230303130313030303030305a170d32363036303130303030",
    "30305a302b31173015060355040a130e7264706b697420726576696577353110300e06035504031307563120526f6f743081",
    "9f300d06092a864886f70d010101050003818d0030818902818100af2476acc5183aa5f1393e551dcec21904b3d880f7672c",
    "c6f11b4aef53ac6f6b4361b7f18f1807fb986d267c349b15e541a71a17f8ff993f7e116df04070c834842ad64e96693cfe5f",
    "817415050313454ca72419f20ad0df73700915aa553f34858dab3f09e63b7a57e9a6ae177ab4377b8bc17992af443616d944",
    "8ca4da17f70203010001300d06092a864886f70d01010b05000381810020bd154e2340734b34dda265f9b83cb4698db457f9",
    "e97aa9414f5e6699101d8be7ff3677c86395dab719935431fb858322c7ac2400fe99608d7262649b0bbdb72ab91f4f737100",
    "b35ea6c28a93ff9e188b64af7db687e3e1ae5367b21f7f37b6125972b0ee65fc6e9128e03ba6df152e0da23426790da6cbae",
    "e61979d405ecee"
);

const LEAF_UNDER_V1: &str = concat!(
    "308201fb30820164a003020102020102300d06092a864886f70d01010b0500302b31173015060355040a130e7264706b6974",
    "20726576696577353110300e06035504031307563120526f6f74301e170d3236303130313030303030305a170d3330303130",
    "313030303030305a303331173015060355040a130e7264706b69742072657669657735311830160603550403130f76312e65",
    "78616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100a4f2fcbf34a885fd2e92",
    "cc5a84da317715ad2c2942587f8d716a5e5fa17e3e10bd601e2bdf9b3ba7b08eb3ba0de8ed5b30b3e5eb2f6dec153f0a599c",
    "5bc00f02c93e3774ef0849e3fad8dcd0cbc7636ef9b92e190a6280b556e9516e80f760977d2c9ff6dbe94391c05733b6fde6",
    "1a04cc7f1500a4a3b996346bd456ea0df4b90203010001a3273025300e0603551d0f0101ff0404030205a030130603551d25",
    "040c300a06082b06010505070301300d06092a864886f70d01010b05000381810091fbe0a1d5c9d2f37e251fd2329028d184",
    "5a212ec8c8cc028af4f2cbd0056be41a4de672bd0ae05111c56b7bf64b962d2b25a7994212dfb21030df93b1b80565eca4e0",
    "23b19a78327c433d1b298243c7acb3bd2eebc3e2eee7cd621943ffec7b56e2095fb0f85102cbe175a9e32c2fdb500e7b16db",
    "0ffba8a3f7aebd79403ddb"
);

const ROOT_BARE: &str = concat!(
    "308201e43082014da003020102020103300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4e6f20424320526f6f74301e170d3236303130313030303030305a170d3336",
    "303130313030303030305a302e31173015060355040a130e7264706b69742072657669657735311330110603550403130a4e",
    "6f20424320526f6f7430819f300d06092a864886f70d010101050003818d0030818902818100bf7a50b79cb42d409613e479",
    "50405fcf760f2eb75f703a7e3bdccf27d179dc43c38ce20e61bedae59e99eed575fc01fe186ad159fcadce0189599473e2f0",
    "381c286eee8050b89b850381cb41808346335735b9b2729915b220aeca38a25c6d03e0fef45016fb245b5155f1028c00725b",
    "7222134e9237c2f8089cd3e5def162630203010001a3123010300e0603551d0f0101ff040403020204300d06092a864886f7",
    "0d01010b0500038181002751f8eda007be85a5356828b373d676b5ba225becc494733723a1e450ab996b8eb1c475b3051d42",
    "79dd2a16be8e1187b9b2dd0d43c47cb08e3ebc95f51830520f717760d4ed28696489a9991cdce74017ddee492d1ddb8dbc3d",
    "d68873e8f95dfa2467164ea71c85309b4cebec738ae1e64824755672021860cac7653b8d6d1c"
);

const LEAF_UNDER_BARE_ROOT: &str = concat!(
    "3082020030820169a003020102020104300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4e6f20424320526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303531173015060355040a130e7264706b69742072657669657735311a3018060355040313116e",
    "6f62632e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100bbd756724c",
    "631710d979f1516dc551ed4751cdef0b1087461200b2c414ae82e6e5b9f6a12f11525b233f839717457de8081a83a7dbc046",
    "5b5c45bd664efe3ab86236c64d814c05d94521be16626fbede3f1b6c17c4a6e3deb86e16561ed35029546e789e6793b0df2a",
    "968a600b608af60d4184bfccc7fcf98249f93e1821696f0203010001a3273025300e0603551d0f0101ff0404030205a03013",
    "0603551d25040c300a06082b06010505070301300d06092a864886f70d01010b0500038181008798e6bda085ba6ab530cbe1",
    "eb2772543de7734c21dd6e6c61ed4662ca97f45279105d9a117a4963184f3c3853166aa92464cab1e76e0df1113b33b917bc",
    "ed0f61a8ced9a963ef6be0d0afffcb49bf08bfde1dd1d12ef7e1226b47fbad4228439c6ed334f78b2f53fe6a30ba54cfa9a5",
    "931ec680f01ae351fbe129c1641cf9a3"
);

const ROOT_C: &str = concat!(
    "308201f53082015ea003020102020105300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3336",
    "303130313030303030305a302e31173015060355040a130e7264706b69742072657669657735311330110603550403130a4d",
    "6978656420526f6f7430819f300d06092a864886f70d010101050003818d0030818902818100bb06646a287cee89a3c6fb0f",
    "e637bedb47a2200376832de08d1b77ea97d5cbc28fe9c6f19c4a7fb0cbf237e748a2b0d677780b2bd97e2ff43e4e6d98397b",
    "cd875068e1169ad3c874803b2164c9ed16f30a8d92e4d40d8da2c9b8a957620626b8c80ced3743e8b191edb2470192b06617",
    "9ffac8d8a559caec965de5e771a168210203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f01",
    "01ff040403020204300d06092a864886f70d01010b0500038181005512c2942c70429a1aed16afd109f1738aa075045750c0",
    "dd98852b9fb7e2fb10718a80ae8127914a2ffb7c845ff3e3742735be82936b3e33dd48572020a6dd32bbd616142f0aa54f22",
    "28793d3e45a7e3904af33af12b6601400579ebbf73b9d57c5ee6902108ec3a9060f7cfa251a1d3ffcf49ba61f9615f9802c5",
    "5e51f863fa"
);

const LEAF_ISSUER_UTF8: &str = concat!(
    "3082020030820169a003020102020106300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "20726576696577353113301106035504030c0a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303531173015060355040a130e7264706b69742072657669657735311a30180603550403131175",
    "7466382e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100bd7640a2c8",
    "d3dc5a9268dc0e49c21222affb80ff29865a5e9a5a44b3343da7b5cf71d7c027b17795385a4db3d9694e1099a08b159533c5",
    "2ea0c417a36b2d7bce11b806e32455e4746cc669aaf14f1908a7f8258a4a83dc44a7122f206ee622f3713ed6a47fc1842e0e",
    "25003781e0b40d04d198f51c0e9afd71fe11601a21ab910203010001a3273025300e0603551d0f0101ff0404030205a03013",
    "0603551d25040c300a06082b06010505070301300d06092a864886f70d01010b050003818100397373f108221b6b4f2c0ccd",
    "9533d1d30201f8a57fc389be2d0a5048d42b9ac8aeb815abcd2be55759bc4cf7e85a750ac9876ae4e77a060afd8abaa13f79",
    "afcdc466a486daec6c125eba461e21ceacae4e7da712e4e5349f0ebd62a64571b2560c098d34f783ce47e5734197aa17e333",
    "93340eadf1e2d9afd2e82ea7257e40bc"
);

const LEAF_ISSUER_FOLDED: &str = concat!(
    "308202053082016ea003020102020107300d06092a864886f70d01010b0500303331173015060355040a130e7264706b6974",
    "2072657669657735311830160603550403130f20204d49584544202020726f6f7420301e170d323630313031303030303030",
    "5a170d3330303130313030303030305a303531173015060355040a130e7264706b69742072657669657735311a3018060355",
    "04031311666f6c642e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100",
    "d7e262c1f0f4554c8e653e01115cb97ab1f49d4529c5a15f3f849886b64b13baa3b36197ea84570e2e67dfc725d1dfe64bce",
    "871caf75a843ccd2cdd2507510a17b49b549caf4cef891dcc6e9cd5dfe54ae2ae12d3a5d3527332435855ce64bdc1802fdc9",
    "20f745e56e5b184021b3da347613331a1290144918535121d15797890203010001a3273025300e0603551d0f0101ff040403",
    "0205a030130603551d25040c300a06082b06010505070301300d06092a864886f70d01010b05000381810040a573cf5b38cc",
    "e414cee15cd3724945adf190d2f78a7cd65f96c7d28340066cdb2fe56389f996fbe32e593c6fda320e10080a57f74ea4f9d5",
    "dd9e163e1d1306c602c43ae49a1a2f454637699888c4fe20ec41a6933a50d1fc8ee36eb8f5eed355ba7dbd1b0e312a115e86",
    "f6fe19c504794294adac393e567431ae486292069a"
);

const LEAF_ISSUER_DIFFERENT: &str = concat!(
    "308202013082016aa003020102020108300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f7a301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303631173015060355040a130e7264706b69742072657669657735311b3019060355040313126f",
    "746865722e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100ad9bd21b",
    "a7de7851b21e854f92848520acd4607a341b7cc84a98be1823f9ba1d5843c1e25a990dbdec3921ccd9964ee2137986231d44",
    "164a369ea0525c88e4ec8fd190f826ce10b752b0c691b0679f6e26b11e8e484e1d6028dfd094b2ae47f3876ba2ff9930cee1",
    "00632df89a1487f5ea37c9587c7324992c34ca3699ffc0970203010001a3273025300e0603551d0f0101ff0404030205a030",
    "130603551d25040c300a06082b06010505070301300d06092a864886f70d01010b050003818100abe12bc6f0ff3353f5bf0d",
    "ae5f859ec62d67f61392fa3ff782f33b9d14d79a8fce51ad1ecf5e3a1e5a3f7242db172c1ff6d066d7391ba060d0cb72ef49",
    "9b97a54201f1fb6e3490a1757be700b91ea88d7d9654e03cc517c9034d77aab2088a537bbf06055aef8db0cfca257ea3f637",
    "a078438dc46b1bd0149dddb15dc0104f35"
);

const LEAF_ISSUER_SAME: &str = concat!(
    "3082020030820169a003020102020109300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303531173015060355040a130e7264706b69742072657669657735311a30180603550403131173",
    "616d652e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100ce692d3453",
    "b3b49e1e8734d14095c7726fb36ec8904f0c49788a1217cc0374d96145d7ed687ca5470b9676af2054fe2ec47899b54144f4",
    "6c80a315136c84b75ec5886192c8db28ea4fcd578c2101dbf26821fb7d4bd7fb87e734c2e97e0b73a003423b43f86c515fcf",
    "9f2d26aa6bd60286eb84f709968f8c548aa9e29e162b890203010001a3273025300e0603551d0f0101ff0404030205a03013",
    "0603551d25040c300a06082b06010505070301300d06092a864886f70d01010b0500038181002d59f912dce147e959f9a4c6",
    "d1065ff9da309ddc065dac403951931a5f0520a9f6a6abc521055ff45508cbce975030e893a93737f5065b76dc2da20f2692",
    "67c46e8a1aefc70b7d36d5bc1c82de1e58d40c70bd8509457a0edde8b8900857b62cd1a6d374fb4fcf137d6cf6e6f1a672b5",
    "912837866a2316f2ab1ce76cc87302ee"
);

const LEAF_NO_ENCIPHERMENT: &str = concat!(
    "308202033082016ca00302010202010a300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303831173015060355040a130e7264706b69742072657669657735311d301b0603550403131473",
    "69676f6e6c792e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100bffe",
    "d2b7ae6c24f7a35ffe0fdd6705fc56a0e101cd5dfbdd8ab5199b81b8a5e8fb056d4bc3287d53bf1014ac2cbcba575d6ae438",
    "0700d182895f81ccc943ca79200d05ab504b17b810920e0ac74d6c73649469ca2865d1e8be1669b8473ad9e8828f3dfca3e2",
    "ee4bc3937709e2f2081a4be28ed85d68b22a15100200b52b9a7b0203010001a3273025300e0603551d0f0101ff0404030207",
    "8030130603551d25040c300a06082b06010505070301300d06092a864886f70d01010b0500038181000c9d9497c0c533caf3",
    "f6071c817600120e5282a6f9c5fe0f3f173b3b23cb501a59cd43ad01f14925d1d439ed6aa30afa13ff458fc9fc504a4e5a01",
    "dd38dfd7d021239ac1f3811a72b1c0e3798ac62661789b4fac43a66a1e40023f5fdbf8d52b1230d4fe1b7d30440594694562",
    "719202d74997a066a7c7b88926610f5a35b698"
);

const LEAF_CLIENT_AUTH_ONLY: &str = concat!(
    "308202023082016ba00302010202010b300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303731173015060355040a130e7264706b69742072657669657735311c301a0603550403131363",
    "6c69656e742e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100a0b916",
    "0008012ea291a4982f4814936b584c236d042337322bfb8f0191fca571d4f757778710062650c93504dd0f394ca8220d8cfd",
    "92a4ea5a31a04e5070ff41ece814c6144c4a40c5a720e97c5b904b02bd6d1c49b06a46aff3246b18fd90e19a8b0ebfbab270",
    "051135c71c8d7f2a5b7851c49a20d717de217824bc59fd9e2b0203010001a3273025300e0603551d0f0101ff0404030205a0",
    "30130603551d25040c300a06082b06010505070302300d06092a864886f70d01010b050003818100803f70bb2feca3b9fedb",
    "3c699802cc974a76ce7a36fb5c2c66321821bad1d9c4aa195433a79a1d44af02f8957191741e90d6bb0904d54a81b3d8642a",
    "577215ccaf5bd42737c0e02f8fc49b61462cdb9a0c999f1a3260c21a9bd32ecf55f0becb633ef5967698e8589da3ba9602a2",
    "462a2653cf4f60f0409fca823a3b04313af0"
);

const LEAF_NO_KU_NO_EKU: &str = concat!(
    "308201d830820141a00302010202010c300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303631173015060355040a130e7264706b69742072657669657735311b30190603550403131270",
    "6c61696e2e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100faa1e933",
    "4d5d8b236ce7e2e05bc93d3d489afa49ba8e823cd35f59b7ca6b802b240ba7031c14ed8364d1d8d3480a5d9b89af4e240766",
    "4658d63eaa36859fe96222de5008d7945ce06487be0b2e70f98576fd6e8254b58f285b7a3c53600320a6e9724bd10d9ac2a6",
    "81fee95f477a7d66ae469d0f3e89e3bb03521606ea5ffb7f0203010001300d06092a864886f70d01010b0500038181006c8b",
    "6641561abf7b943433f43ed03c0093cebf2fec6cb75bfd8d4564490aeb50fd91cd59994a1d5bbf2397e596bfe1c7202b8a38",
    "742fe72259dcab55b22159686541e957f81ee3b93d0dc05a036d30b18a993893c9979b61ba510d9f57f1912e0ff7e506d1a3",
    "30f29807b2d8643471a3c00e07f150f383f8ed4d65dde67387d8"
);

const LEAF_ANY_EKU: &str = concat!(
    "308201eb30820154a00302010202010d300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303431173015060355040a130e7264706b69742072657669657735311930170603550403131061",
    "6e792e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100b54cdcc81f6a",
    "9ed1428ff6630f8d43d23db9fb9f50c183e49d3d321088ded9d8dc87515ac2b66f651d466956ef0d5e3f202f6ef8041a8da3",
    "978c653969312d86a259bbc00efe89e9f0e6aec914022975f84bb593c28c2a54385566e11579cb9668155275804ee21022fc",
    "453d3a89f5161611255c22eb8aa8c1ae9b633dde98150203010001a3133011300f0603551d25040830060604551d2500300d",
    "06092a864886f70d01010b05000381810063e159cce3ae8e2fba931b30a8c8436d375cf80e6ac5a0c4c3a42f2ae95ae2d017",
    "a427a9fc45ee71f326e3f9532f24a15e5902858fbca722d7b356ceb3d4cdac15024cda850cbee4bc889b01df9747a1eb8bd3",
    "4fbe64d2efa1cf889151d3908d21fdb8d7c062be64f0e56bb22ec01f992a113aa35260a19ffb8775c2f71a2aa9"
);

const LEAF_EC_KEY: &str = concat!(
    "3082018d3081f7a00302010202010e300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b697420",
    "72657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d333030",
    "3130313030303030305a303331173015060355040a130e7264706b69742072657669657735311830160603550403130f6563",
    "2e6578616d706c652e746573743059301306072a8648ce3d020106082a8648ce3d030107034200045d84c4e02ced5aa9c68d",
    "a0e2838e866fb776a3540674b01bfd3bf3ffda1eb09e83609b7b8ad6fd6c0bfd1121e9b0f3c993040073001eaf67b32edaa8",
    "2518dc50300d06092a864886f70d01010b0500038181006d7b16da91338e8290beb9075b6d5bb80ef401dc7b437ccf2dc821",
    "d78cc8ec373663a18033062b789c6bb9701f172c02f31645554464846df1e705ffe7e08afa83a5d7d832b9f2dd863442b1c9",
    "e64145e417a2403b0b02a60e26c03e66d8c9a078b11c6fcd13ee5aa4f4e536626b44ee86f70b2c017b0cc2d42af1063c68e3",
    "f1"
);

const LEAF_RSA_TRAILING: &str = concat!(
    "308201d930820142a00302010202010f300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303631173015060355040a130e7264706b69742072657669657735311b30190603550403131274",
    "7261696c2e6578616d706c652e746573743081a0300d06092a864886f70d010101050003818e0030818902818100da3dbc39",
    "a99e2b6908de359c29f6b0ac8768b4c01a4829f41891a9749ee3a96e88390b03ce7efec6b67d99f46dd2a7c257a03fd9fe47",
    "62e44211133d6468d29ddd59893204207694405c8b83e5b193aabbf081c8b6998145cf872ef7e8d9aec49cc07a16e10ae7b1",
    "400bace15d200000dc4864a91747985fd47afccaddbe69bb020301000100300d06092a864886f70d01010b05000381810083",
    "936e1d810bb0730f74d5727e2ac2baa81d4b175ead76356bb11371bf521f9a8135f38fa9df3fe166a353526a19bd47c9f4fd",
    "b4eaa34d56f5cd864df3f96bee02fc5b9edbf18494bdbe6ef9b6b8e5c854a42b8a7150b93d963a7ab79c1b52272652cad124",
    "475945d86d935ddb9e2115f55a5cce391427f75eee418c3c26ec76"
);

const LEAF_RSA_NEGATIVE: &str = concat!(
    "308201d53082013ea003020102020110300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303431173015060355040a130e7264706b6974207265766965773531193017060355040313106e",
    "65672e6578616d706c652e7465737430819e300d06092a864886f70d010101050003818c00308188028180d34b1d10bf7a8f",
    "1b311799386ff313bbc94f08e841da29cdb12963578d889be60d3a658612df10943c6a7926e497eb1bf38d1e7c504c15a83b",
    "6213960e3a6b65dcdb830df3f65a4bd2228955c7f0916ef01322cbed61f9c5fb9284faebfc05dd0b75b9ccf2204e96c0d53a",
    "9bf0fdb25cb05d9d8535e7243963698d57ade057a90203010001300d06092a864886f70d01010b0500038181004e35d6a414",
    "4746c32d80e628254748fa355d0aeed79545af4e432cfbcca94c762bb90ec2b98ac0ba8c3b569d735d051bb437c29b96f13c",
    "ec654a33342012685326634719ab32cfc07592844737372f1c4f7dc17b05e2501e810f6f74baab0d9b31af6a07e3b19fb79c",
    "4c6bf92ab1133b93cb677704323ee4c8d8963fe9814eb7"
);

const LEAF_RSA_PARAMS: &str = concat!(
    "308201db30820144a003020102020111300d06092a864886f70d01010b0500302e31173015060355040a130e7264706b6974",
    "2072657669657735311330110603550403130a4d6978656420526f6f74301e170d3236303130313030303030305a170d3330",
    "303130313030303030305a303731173015060355040a130e7264706b69742072657669657735311c301a0603550403131370",
    "6172616d732e6578616d706c652e746573743081a1300f06092a864886f70d0101010402010203818d0030818902818100cc",
    "c4553dd06e8e9dcba4b845e20c9774ce6fe09e0be0674b24e1eb900172e30c06efc959f705b8dc7407470d384c04c12bfa26",
    "e5e3ac37ca3711c67157865c8623fbbf37984b80551cb3489f39efa2ad878161e54a0340adb0cfb4d4a61e084b4ca667c3e8",
    "f9a5ac93539c5c3dfcb3886614ab00e313f777fbb0a7d5c3d79db10203010001300d06092a864886f70d01010b0500038181",
    "0074616a23f7a6df215beb60f5077cc524ae00cb139ec264445d4d49114c9090ad45d48d8b1e1e1118a02a18bc391cdf7963",
    "ec244e531a1aba70d444e1c55dbc393eaea969ccdf5e9b38e47f02c6094ab4e16466761fa136d90546003a41c21993cc05ae",
    "95bc342e761e1fc9231889a6e8b944ed19bb480648b01beb8a9f333486"
);

#[allow(clippy::trivially_copy_pass_by_ref)]
fn run_with(
    chain: &[&str],
    anchors: &[&str],
    now: i64,
    options: &ValidationOptions,
) -> Result<ChainReport, ValidationError> {
    let chain: Vec<Vec<u8>> = chain.iter().map(|h| hex(h)).collect();
    let anchors: Vec<Vec<u8>> = anchors.iter().map(|h| hex(h)).collect();
    let c: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let a: Vec<&[u8]> = anchors.iter().map(Vec::as_slice).collect();
    validate_chain_with(&c, &a, now, options)
}

fn as_info() -> ValidationOptions {
    ValidationOptions {
        anchor_is_trust_information: true,
        ..ValidationOptions::default()
    }
}

#[allow(clippy::unnecessary_wraps)]
fn ok(path_len: usize) -> Result<ChainReport, ValidationError> {
    Ok(ChainReport {
        anchor: 0,
        path_len,
    })
}

#[test]
fn defaults_are_what_validate_chain_does() {
    let d = ValidationOptions::default();
    assert!(!d.anchor_is_trust_information);
    assert_eq!(d.names, NameMatching::Der);
    assert_eq!(d.min_rsa_bits, 0);
    assert!(!d.require_key_encipherment && !d.require_server_auth);
    // The same answer from both entry points, for a good chain and for a refused one.
    assert_eq!(
        run_with(&[ROOT, INTER, LEAF], &[ROOT], T_2026_12_02, &d),
        Ok(run(&[ROOT, INTER, LEAF], &[ROOT], T_2026_12_02).unwrap())
    );
    assert_eq!(
        run_with(&[ROOT, INTER, LEAF], &[ROOT], T_2027_07_01, &d),
        Err(ValidationError::Chain(
            run(&[ROOT, INTER, LEAF], &[ROOT], T_2027_07_01).unwrap_err()
        ))
    );
}

#[test]
fn a_v1_root_is_usable_as_trust_anchor_information() {
    // The review's `root_v1`: a version 1 root has no basicConstraints, so by default it is "not a
    // CA"; `openssl verify` accepts it as a trust anchor (checked), and RFC 5280 6.1.1 (d) asks for
    // no such thing. At 2026-03-01 the root is inside its validity window.
    let chain = [LEAF_UNDER_V1];
    assert_eq!(
        run(&chain, &[ROOT_V1], T_2026_03_01),
        Err(ChainError::NotCa { index: 0 })
    );
    assert_eq!(
        run_with(&chain, &[ROOT_V1], T_2026_03_01, &as_info()),
        ok(2)
    );
    // The root as the first chain certificate (byte-identical to the anchor) too.
    assert_eq!(
        run_with(
            &[ROOT_V1, LEAF_UNDER_V1],
            &[ROOT_V1],
            T_2026_03_01,
            &as_info()
        ),
        ok(2)
    );
    // At 2026-12-02 the root's own window has passed: refused by default (expired comes before
    // the CA test), accepted as trust anchor information (6.1.1 (d) names no validity input;
    // `openssl verify` does check a root's window and would say "expired" here); the leaf's
    // window is still checked.
    assert_eq!(
        run(&chain, &[ROOT_V1], T_2026_12_02),
        Err(ChainError::Expired { index: 0 })
    );
    assert_eq!(
        run_with(&chain, &[ROOT_V1], T_2026_12_02, &as_info()),
        ok(2)
    );
    assert_eq!(
        run_with(&chain, &[ROOT_V1], T_2031_01_01, &as_info()),
        Err(ValidationError::Chain(ChainError::Expired { index: 1 }))
    );
    // Information is not a free pass: a leaf signed by another key still fails.
    assert_eq!(
        run_with(&[LEAF_UNDER_V1], &[ROOT_C], T_2026_03_01, &as_info()),
        Err(ValidationError::Chain(ChainError::UntrustedRoot))
    );
    assert_eq!(
        run_with(&[LEAF_ISSUER_SAME], &[ROOT_V1], T_2026_03_01, &as_info()),
        Err(ValidationError::Chain(ChainError::UntrustedRoot))
    );
}

#[test]
fn a_root_without_basic_constraints_is_usable_as_trust_anchor_information() {
    // The review's `root_no_bc` (`openssl verify` accepts it).
    let chain = [LEAF_UNDER_BARE_ROOT];
    assert_eq!(
        run(&chain, &[ROOT_BARE], T_2026_12_02),
        Err(ChainError::NotCa { index: 0 })
    );
    assert_eq!(
        run_with(&chain, &[ROOT_BARE], T_2026_12_02, &as_info()),
        ok(2)
    );
    // The signature of the first certificate is still checked under the anchor's key: the leaf of
    // the other root claims another issuer, and a name collision cannot be forged here.
    assert_eq!(
        run_with(
            &[LEAF_UNDER_BARE_ROOT],
            &[ROOT_V1],
            T_2026_12_02,
            &as_info()
        ),
        Err(ValidationError::Chain(ChainError::UntrustedRoot))
    );
}

#[test]
fn names_compare_by_rfc5280_7_1_for_ascii_when_asked() {
    // The review's `issuer_printable_vs_utf8`: the same text, PrintableString in the root's
    // subject and UTF8String in the leaf's issuer (`openssl verify` accepts the chain, as it does
    // the case-folded and space-padded form). By default the DER differs, so no root matches.
    let rfc = ValidationOptions {
        names: NameMatching::Rfc5280,
        ..ValidationOptions::default()
    };
    for leaf in [LEAF_ISSUER_UTF8, LEAF_ISSUER_FOLDED] {
        assert_eq!(
            run(&[leaf], &[ROOT_C], T_2026_12_02),
            Err(ChainError::UntrustedRoot),
            "default is DER octets"
        );
        assert_eq!(run_with(&[leaf], &[ROOT_C], T_2026_12_02, &rfc), ok(2));
    }
    // A different name stays different, and so does a different attribute type.
    assert_eq!(
        run_with(&[LEAF_ISSUER_DIFFERENT], &[ROOT_C], T_2026_12_02, &rfc),
        Err(ValidationError::Chain(ChainError::UntrustedRoot))
    );
    // Identical names work in both modes.
    assert_eq!(
        run(&[LEAF_ISSUER_SAME], &[ROOT_C], T_2026_12_02).map(|r| r.path_len),
        Ok(2)
    );
    assert_eq!(
        run_with(&[LEAF_ISSUER_SAME], &[ROOT_C], T_2026_12_02, &rfc),
        ok(2)
    );
    // The same at the Name level.
    let root = hex(ROOT_C);
    let root = Certificate::parse(&root).unwrap();
    let utf8 = hex(LEAF_ISSUER_UTF8);
    let utf8 = Certificate::parse(&utf8).unwrap();
    let diff = hex(LEAF_ISSUER_DIFFERENT);
    let diff = Certificate::parse(&diff).unwrap();
    assert_ne!(utf8.issuer, root.subject);
    assert!(utf8.issuer.matches(&root.subject));
    assert!(root.subject.matches(&utf8.issuer));
    assert!(!diff.issuer.matches(&root.subject));
    assert!(root.subject.matches(&root.subject));
    // The leaf's own subject is a different name entirely.
    assert!(!utf8.subject.matches(&root.subject));
}

#[test]
fn a_chain_that_validates_always_has_a_usable_server_key() {
    // The review's lenient cases: a non-RSA leaf, trailing data in the RSAPublicKey, a negative
    // modulus and garbage parameters used to validate while `server_public_key()` rejected them.
    // (`openssl verify` still accepts these chains: it does not look at the leaf's key; this crate
    // does because the key is the one the client random is encrypted under.)
    for (name, leaf) in [
        ("EC key", LEAF_EC_KEY),
        ("trailing data", LEAF_RSA_TRAILING),
        ("negative modulus", LEAF_RSA_NEGATIVE),
        ("garbage parameters", LEAF_RSA_PARAMS),
    ] {
        let der = hex(leaf);
        assert!(
            Certificate::parse(&der).unwrap().public_key().is_err(),
            "{name}: the key is not usable"
        );
        assert_eq!(
            run(&[leaf], &[ROOT_C], T_2026_12_02),
            Err(ChainError::UnsupportedKey { index: 1 }),
            "{name}"
        );
        assert_eq!(
            run_with(
                &[ROOT_C, leaf],
                &[ROOT_C],
                T_2026_12_02,
                &ValidationOptions::default()
            ),
            Err(ValidationError::Chain(ChainError::UnsupportedKey {
                index: 1
            })),
            "{name}"
        );
    }
    // The good leaves validate and their key is usable.
    for leaf in [LEAF_NO_KU_NO_EKU, LEAF_ANY_EKU, LEAF_ISSUER_SAME] {
        assert_eq!(
            run(&[leaf], &[ROOT_C], T_2026_12_02).map(|r| r.path_len),
            Ok(2)
        );
        assert!(Certificate::parse(&hex(leaf)).unwrap().public_key().is_ok());
    }
    // Through the container: `validate` and `server_public_key` agree.
    let certs = vec![hex(ROOT_C), hex(LEAF_RSA_NEGATIVE)];
    let chain = ServerCertificateChain::new(false, certs).unwrap();
    let root = hex(ROOT_C);
    assert!(chain.validate(&[root.as_slice()], T_2026_12_02).is_err());
    assert!(chain.server_public_key().is_err());
}

#[test]
fn leaf_key_usage_and_extended_key_usage_are_optional_checks() {
    let both = ValidationOptions {
        require_key_encipherment: true,
        require_server_auth: true,
        ..ValidationOptions::default()
    };
    let none = ValidationOptions::default();
    // Without the options every one of these validates.
    for leaf in [
        LEAF_NO_ENCIPHERMENT,
        LEAF_CLIENT_AUTH_ONLY,
        LEAF_NO_KU_NO_EKU,
        LEAF_ANY_EKU,
    ] {
        assert_eq!(run_with(&[leaf], &[ROOT_C], T_2026_12_02, &none), ok(2));
    }
    // keyUsage without keyEncipherment (digitalSignature only).
    assert_eq!(
        run_with(&[LEAF_NO_ENCIPHERMENT], &[ROOT_C], T_2026_12_02, &both),
        Err(ValidationError::KeyUsage { index: 1 })
    );
    // extKeyUsage with clientAuth only.
    assert_eq!(
        run_with(&[LEAF_CLIENT_AUTH_ONLY], &[ROOT_C], T_2026_12_02, &both),
        Err(ValidationError::ExtendedKeyUsage { index: 1 })
    );
    let sa = ValidationOptions {
        require_server_auth: true,
        ..none
    };
    let ke = ValidationOptions {
        require_key_encipherment: true,
        ..none
    };
    // Each option on its own looks only at its own extension.
    assert_eq!(
        run_with(&[LEAF_NO_ENCIPHERMENT], &[ROOT_C], T_2026_12_02, &sa),
        ok(2)
    );
    assert_eq!(
        run_with(&[LEAF_CLIENT_AUTH_ONLY], &[ROOT_C], T_2026_12_02, &ke),
        ok(2)
    );
    // Absent extensions pass, and so does a certificate with serverAuth and keyEncipherment.
    for leaf in [LEAF_NO_KU_NO_EKU, LEAF_ISSUER_SAME] {
        assert_eq!(run_with(&[leaf], &[ROOT_C], T_2026_12_02, &both), ok(2));
    }
    // anyExtendedKeyUsage alone does not name serverAuth (RFC 5280 4.2.1.12: an application that
    // needs a particular purpose MAY reject it; `openssl verify -purpose sslserver` does).
    assert_eq!(
        run_with(&[LEAF_ANY_EKU], &[ROOT_C], T_2026_12_02, &sa),
        Err(ValidationError::ExtendedKeyUsage { index: 1 })
    );
    // A chain error is still a chain error.
    assert_eq!(
        run_with(&[LEAF_NO_ENCIPHERMENT], &[ROOT_C], T_2032_01_01, &both),
        Err(ValidationError::Chain(ChainError::Expired { index: 1 }))
    );
    // The existing (real, OpenSSL-made) leaf has digitalSignature, keyEncipherment and serverAuth.
    assert_eq!(
        run_with(&[ROOT, INTER, LEAF], &[ROOT], T_2026_12_02, &both).map(|r| r.path_len),
        Ok(3)
    );
    assert_eq!(
        ValidationError::KeyUsage { index: 1 }.to_string(),
        "certificate 1: key usage lacks keyEncipherment"
    );
    assert_eq!(
        ValidationError::ExtendedKeyUsage { index: 1 }.to_string(),
        "certificate 1: extended key usage lacks serverAuth"
    );
}

#[test]
fn min_rsa_bits_is_a_policy_the_caller_can_set() {
    let at = |bits| ValidationOptions {
        min_rsa_bits: bits,
        ..ValidationOptions::default()
    };
    let chain = [ROOT, INTER, LEAF];
    // All three keys have 1024-bit moduli.
    assert_eq!(
        run_with(&chain, &[ROOT], T_2026_12_02, &at(1024)).map(|r| r.path_len),
        Ok(3)
    );
    assert_eq!(
        run_with(&chain, &[ROOT], T_2026_12_02, &at(1025)),
        Err(ValidationError::Chain(ChainError::UnsupportedKey {
            index: 0
        }))
    );
    assert_eq!(
        run_with(&chain, &[ROOT], T_2026_12_02, &at(2048)),
        Err(ValidationError::Chain(ChainError::UnsupportedKey {
            index: 0
        }))
    );
    // It applies to the anchor's key, which verifies the leaf.
    assert_eq!(
        run_with(&[LEAF_ISSUER_SAME], &[ROOT_C], T_2026_12_02, &at(2048)),
        Err(ValidationError::Chain(ChainError::UnsupportedKey {
            index: 0
        }))
    );
    // As trust anchor information the anchor's key is still held to it.
    let info = ValidationOptions {
        min_rsa_bits: 2048,
        ..as_info()
    };
    assert_eq!(
        run_with(&[LEAF_UNDER_V1], &[ROOT_V1], T_2026_03_01, &info),
        Err(ValidationError::Chain(ChainError::UnsupportedKey {
            index: 0
        }))
    );
}

/// The low octet of `n`.
fn byte(n: usize) -> u8 {
    u8::try_from(n & 0xff).unwrap()
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 0x80 => v.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => v.extend([0x81, u8::try_from(n).unwrap()]),
        n if n < 0x1_0000 => v.extend([0x82, byte(n >> 8), byte(n)]),
        n => v.extend([0x83, byte(n >> 16), byte(n >> 8), byte(n)]),
    }
    v.extend(content);
    v
}

/// `LEAF_NO_KU_NO_EKU` re-assembled with `exts` as its extension list; the signature is the old one,
/// which `Certificate::parse` does not check.
fn with_extensions(exts: &[Vec<u8>]) -> Vec<u8> {
    let base = hex(LEAF_NO_KU_NO_EKU);
    let cert = Certificate::parse(&base).unwrap();
    let tbs_at = offset_of(&base, cert.tbs);
    let tbs_content = &cert.tbs[header_len(cert.tbs)..];
    let rest = &base[tbs_at + cert.tbs.len()..];
    let list: Vec<u8> = exts.concat();
    let mut body = tbs_content.to_vec();
    body.extend(der(0xa3, &der(0x30, &list)));
    let mut whole = der(0x30, &body);
    whole.extend(rest);
    der(0x30, &whole)
}

fn header_len(tlv: &[u8]) -> usize {
    if tlv[1] < 0x80 {
        2
    } else {
        2 + usize::from(tlv[1] & 0x7f)
    }
}

fn extension(oid_tail: [u8; 3]) -> Vec<u8> {
    let oid = [
        0x2b,
        0x06,
        0x01,
        0x04,
        0x01,
        oid_tail[0],
        oid_tail[1],
        oid_tail[2],
    ];
    let mut v = der(0x06, &oid);
    v.extend(der(0x04, &[]));
    der(0x30, &v)
}

#[test]
fn certificate_parse_is_bounded_and_the_duplicate_extension_check_scales() {
    // Sizes: one octet over the cap is TooLong before any parsing; at the cap the input is
    // parsed (and is of course not a certificate).
    assert_eq!(MAX_CERTIFICATE_LEN, 1 << 20);
    let big = vec![0x30u8; MAX_CERTIFICATE_LEN + 1];
    assert_eq!(
        Certificate::parse(&big).unwrap_err(),
        Error::TooLong("certificate")
    );
    assert_ne!(
        Certificate::parse(&big[..MAX_CERTIFICATE_LEN]).unwrap_err(),
        Error::TooLong("certificate")
    );
    // The re-assembly helper with the same (empty) list as the original round-trips: sanity.
    let one = with_extensions(&[extension([0, 0, 0])]);
    Certificate::parse(&one).unwrap();
    // 15 000 distinct non-critical extensions parse (the check used to compare each with all the
    // earlier ones); a duplicate of any of them is refused, wherever it is.
    let many: Vec<Vec<u8>> = (0..15_000usize)
        .map(|i| extension([byte(i / 225), byte((i / 15) % 15), byte(i % 15)]))
        .collect();
    let der_many = with_extensions(&many);
    assert!(der_many.len() < MAX_CERTIFICATE_LEN);
    Certificate::parse(&der_many).unwrap();
    for at in [0usize, 7_000, 14_999] {
        let mut dup = many.clone();
        dup.push(many[at].clone());
        assert_eq!(
            Certificate::parse(&with_extensions(&dup)).unwrap_err(),
            Error::Invalid("duplicate extension (RFC 5280 4.2)")
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Audit (`docs/notes/audit-conn.md`): changes to a real certificate's DER, one element at a time.
// The signature no longer matches, which `Certificate::parse` does not check.
// ---------------------------------------------------------------------------------------------

fn der_tlv(b: &[u8]) -> (u8, &[u8], usize) {
    let (len, hdr) = if b[1] < 0x80 {
        (usize::from(b[1]), 2)
    } else {
        let n = usize::from(b[1] & 0x7f);
        (
            b[2..2 + n]
                .iter()
                .fold(0, |a, &x| (a << 8) | usize::from(x)),
            2 + n,
        )
    };
    (b[0], &b[hdr..hdr + len], hdr + len)
}

fn der_put_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&x| x == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend(bytes);
    }
}

/// Replace every TLV equal to `old` in the tree of constructed elements of `der` and re-length
/// every element above a replacement.
fn replace_tlv(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    if der == old {
        return new.to_vec();
    }
    let (tag, content, total) = der_tlv(der);
    assert_eq!(total, der.len());
    if tag & 0x20 == 0 {
        return der.to_vec();
    }
    let mut body = Vec::new();
    let mut at = 0;
    while at < content.len() {
        let (_, _, n) = der_tlv(&content[at..]);
        body.extend(replace_tlv(&content[at..at + n], old, new));
        at += n;
    }
    let mut out = vec![tag];
    der_put_len(&mut out, body.len());
    out.extend(body);
    out
}

/// `organizationName` (2.5.4.10) as an OID element, which the root certificate uses in both names.
const OID_O: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x0a];

/// Mutation: `out.push_str(".?")` deleted in the dotted OID printer. An arc that does not fit 64
/// bits prints as `?` (the certificate parses, because the attribute type is only checked for a
/// well-formed OID), so the name summary stays readable; an arc that fits prints in full.
#[test]
fn name_summary_marks_an_oid_arc_beyond_64_bits() {
    let root = hex(ROOT);
    // 2.5 followed by an arc of ten 7-bit groups.
    let mut big = vec![0x06, 0x0b, 0x55];
    big.extend_from_slice(&[0xff; 9]);
    big.push(0x7f);
    let cert_der = replace_tlv(&root, &OID_O, &big);
    assert_ne!(cert_der, root);
    let cert = Certificate::parse(&cert_der).unwrap();
    assert_eq!(cert.issuer.summary(), "2.5.?=rdpkit test, CN=Test Root");
    let cert_der = replace_tlv(&root, &OID_O, &[0x06, 0x03, 0x55, 0x04, 0x63]);
    let cert = Certificate::parse(&cert_der).unwrap();
    assert_eq!(cert.issuer.summary(), "2.5.4.99=rdpkit test, CN=Test Root");
}

/// Mutation: `[0x55, 0x04, 5] => "serialNumber"` made 6. Every short attribute label of the name
/// summary (RFC 5280 4.1.2.4; `id-at` 2.5.4) is the one its arc says.
#[test]
fn name_summary_labels_follow_the_id_at_arcs() {
    let root = hex(ROOT);
    for (arc, label) in [
        (3, "CN"),
        (5, "serialNumber"),
        (6, "C"),
        (7, "L"),
        (8, "ST"),
        (10, "O"),
        (11, "OU"),
    ] {
        let der = replace_tlv(&root, &OID_O, &[0x06, 0x03, 0x55, 0x04, arc]);
        let cert = Certificate::parse(&der).unwrap();
        assert_eq!(
            cert.issuer.summary(),
            format!("{label}=rdpkit test, CN=Test Root")
        );
    }
}

/// Mutation: `u32::from_be_bytes([p[0], p[1], p[2], p[3]])` with `p[2]` read as `p[3]`. A
/// `UniversalString` (UCS-4, big-endian) value prints as its characters.
#[test]
fn name_summary_reads_universal_string_values() {
    let root = hex(ROOT);
    let old = [
        0x0c, 0x09, b'T', b'e', b's', b't', b' ', b'R', b'o', b'o', b't',
    ];
    // "A", an e with an acute accent, and U+1F600.
    let new = [
        0x1c, 0x0c, 0, 0, 0, 0x41, 0, 0, 0, 0xe9, 0, 0x01, 0xf6, 0x00,
    ];
    let der = replace_tlv(&root, &old, &new);
    assert_ne!(der, root);
    let cert = Certificate::parse(&der).unwrap();
    assert_eq!(cert.issuer.summary(), "O=rdpkit test, CN=A\u{e9}\u{1f600}");
}

/// Mutation: `top.finish()?` deleted in `parse_basic_constraints`. An element after the
/// `BasicConstraints` SEQUENCE inside the extension value is refused.
#[test]
fn basic_constraints_with_trailing_octets_is_refused() {
    let root = hex(ROOT);
    let old = [0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff];
    let new = [0x04, 0x07, 0x30, 0x03, 0x01, 0x01, 0xff, 0x05, 0x00];
    let der = replace_tlv(&root, &old, &new);
    assert_ne!(der, root);
    assert!(Certificate::parse(&der).is_err());
}

/// Mutation: `directory_string(a.tag) && directory_string(b.tag)` made `||`. Only two
/// `PrintableString` or `UTF8String` values compare ignoring case; an `IA5String` against a
/// `UTF8String` that differs in case is a different name, whichever side it is on.
#[test]
fn names_match_ignoring_case_only_between_directory_strings() {
    let root_der = hex(ROOT);
    let root = Certificate::parse(&root_der).unwrap();
    let old = [
        0x0c, 0x0b, b'r', b'd', b'p', b'k', b'i', b't', b' ', b't', b'e', b's', b't',
    ];
    let mut upper = vec![0x0c, 0x0b];
    upper.extend_from_slice(b"RDPKIT TEST");
    let mut ia5 = vec![0x16, 0x0b];
    ia5.extend_from_slice(b"RDPKIT TEST");
    let utf8_der = replace_tlv(&root_der, &old, &upper);
    let ia5_der = replace_tlv(&root_der, &old, &ia5);
    let utf8_upper = Certificate::parse(&utf8_der).unwrap();
    let ia5_upper = Certificate::parse(&ia5_der).unwrap();
    assert!(
        root.issuer.matches(&utf8_upper.issuer),
        "UTF8 against UTF8 folds case"
    );
    assert!(!root.issuer.matches(&ia5_upper.issuer));
    assert!(!ia5_upper.issuer.matches(&root.issuer));
}

/// Mutation: `let mut start = true` made `false` in the OID check. The first octet of an OID
/// (and of every arc) must not be 0x80 (X.690 8.19.2), so such an attribute type is refused.
#[test]
fn an_oid_whose_first_arc_starts_with_0x80_is_refused() {
    let root = hex(ROOT);
    let der = replace_tlv(&root, &OID_O, &[0x06, 0x03, 0x80, 0x04, 0x0a]);
    assert_ne!(der, root);
    assert_eq!(
        Certificate::parse(&der).err(),
        Some(Error::Invalid("attribute type OID"))
    );
}
