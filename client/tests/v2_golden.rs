// checks that the V2 encooder makes the same bytes as the encoder whose transactions landed on Edgenet.
// The expected bytes come from that older encoder, run once on the same inputs with the same keys.



use ed25519_dalek::SigningKey;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use vector_tunneling_client::v2::compile;


const GOLDEN: &str = "820100020c00000009090909090909090909090909090909090909090909090909090909090909090205ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c0101010101010101010101010101010101010101010101010101010101010101020202020202020202020202020202020202020202020202020202020202020205050505050505050505050505050505050505050505050505050505050505050606060606060606060606060606060606060606060606060606060606060606c05c1500000004000302030004032c010102010203020003abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab000dcbad6c738cf8fb92b09c0fe5710394c48d3bd33dbfc4ae98a8deef9b2703b53e1773e6db60f56ef08f6458561a491fbeae327cc9d9e51136121e0311e36606";



fn inputs() -> (SigningKey, Vec<Instruction>) {
    let payer = SigningKey::from_bytes(&[7; 32]);
    let payer_address = Address::new_from_array(payer.verifying_key().to_bytes());
    let at = |byte: u8| Address::new_from_array([byte; 32]);
    let instructions = vec![
        Instruction {
            program_id: at(5),
            accounts: vec![
                AccountMeta::new(at(1), false),
                AccountMeta::new_readonly(at(2), false),
            ],
            data: vec![1, 2, 3],
        },
        Instruction {
            program_id: at(6),
            accounts: vec![
                AccountMeta::new(at(2), false),
                AccountMeta::new(payer_address, true),
                AccountMeta::new_readonly(at(5), false),
            ],
            data: vec![0xab; 300],
        },
    ];
    (payer, instructions)
}


#[test]
fn the_bytes_are_those_of_the_encoder_that_landed() {
    let (payer, instructions) = inputs();
    let tx = compile(&payer, &instructions, 1_400_000, 256 * 1024, [9; 32]).unwrap();
    let hex: String = tx.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, GOLDEN);
}


#[test]
fn a_signer_other_than_the_payer_is_refused() {
    let (payer, mut instructions) = inputs();
    //another key asks to sign, and no key here can sign for it.
    instructions[0].accounts[0].is_signer = true;
    assert!(compile(&payer, &instructions, 1_400_000, 256 * 1024, [9; 32]).is_err());
}


#[test]
fn a_transaction_over_8192_bytes_is_refused() {
    let (payer, mut instructions) = inputs();
    instructions[1].data = vec![0; 8_192];
    assert!(compile(&payer, &instructions, 1_400_000, 256 * 1024, [9; 32]).is_err());
}


#[test]
fn size_is_the_length_of_the_signed_transaction() {
    let (payer, instructions) = inputs();
    let payer_address = Address::new_from_array(payer.verifying_key().to_bytes());
    let tx = compile(
        &payer,
        &instructions,
        vector_tunneling_client::v2::COMPUTE_LIMIT,
        vector_tunneling_client::v2::LOADED_DATA_LIMIT,
        [0; 32],
    )
    .unwrap();
    assert_eq!(
        vector_tunneling_client::v2::size(&payer_address, &instructions).unwrap(),
        tx.len()
    );
}
