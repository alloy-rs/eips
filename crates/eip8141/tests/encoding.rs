//! Wire-format and validation regressions for frame transaction types.

use alloy_eip8141::*;
use alloy_primitives::{Address, Bytes, U256, hex};
use alloy_rlp::{Decodable, Encodable};

fn roundtrip<T: Encodable + Decodable + PartialEq + core::fmt::Debug>(value: T) {
    let encoded = alloy_rlp::encode(&value);
    assert_eq!(encoded.len(), value.length());
    let mut bytes = encoded.as_slice();
    assert_eq!(T::decode(&mut bytes).unwrap(), value);
    assert!(bytes.is_empty());
}

#[test]
fn rlp_fixtures() {
    assert_eq!(alloy_rlp::encode(Frame::default()), hex!("c8808080c280808080"));
    let receipt = FrameReceiptPayload::<alloy_primitives::Log> {
        cumulative_gas_used: 0,
        payer: Address::ZERO,
        frame_receipts: vec![FrameReceipt {
            status: FrameStatus::Success,
            gas_used: FrameGasUsed::default(),
            logs: vec![],
        }],
    };
    assert_eq!(
        alloy_rlp::encode(&receipt),
        hex!("dd80940000000000000000000000000000000000000000c6c501c28080c0")
    );
    roundtrip(receipt);
    roundtrip(Frame::new(
        FrameMode::Sender,
        ATOMIC_BATCH_FLAG,
        Address::repeat_byte(0x11).into(),
        FrameLimits { execution: u64::MAX, state: 1 },
        U256::MAX,
        Bytes::from(vec![0xa5; 100]),
    ));
    roundtrip(TransactionFees { max_priority_fee_per_gas: U256::MAX, max_fee: U256::MAX });
}

#[test]
fn optional_addresses_preserve_encoding_and_reject_invalid_lengths() {
    for address in [FrameAddress::Empty, Address::ZERO.into(), Address::repeat_byte(1).into()] {
        let raw = Bytes::copy_from_slice(address.as_bytes());
        assert_eq!(raw.len(), address.address().map_or(0, |_| 20));
        assert_eq!(alloy_rlp::encode(address), alloy_rlp::encode(raw));
        roundtrip(address);
    }
    assert_ne!(FrameAddress::Empty, FrameAddress::from(Address::ZERO));
    for size in [1, 19, 21, 32] {
        let bytes = vec![1; size];
        assert_eq!(
            FrameAddress::try_from(bytes.as_slice()),
            Err(Eip8141Error::InvalidAddressLength(size))
        );
        let encoded = alloy_rlp::encode(Bytes::from(bytes));
        assert!(FrameAddress::decode(&mut encoded.as_slice()).is_err());
    }
    // The third list element is a one-byte target: it must not become the sender sentinel.
    assert!(Frame::decode(&mut hex!("c8808001c280808080").as_slice()).is_err());
    assert!(FrameAddress::decode(&mut hex!("c0").as_slice()).is_err());
}

#[test]
fn invalid_discriminants_and_noncanonical_rlp() {
    for input in [&[4u8][..], &[0x81, 1][..], &[0xc0][..]] {
        assert!(FrameMode::decode(&mut &*input).is_err());
        assert!(FrameStatus::decode(&mut &*input).is_err());
    }
    assert_eq!(FrameMode::try_from(4), Err(Eip8141Error::InvalidMode(4)));
    assert_eq!(FrameMode::try_from(3), Ok(FrameMode::Proof));
    assert_eq!(FrameMode::try_from(5), Err(Eip8141Error::InvalidMode(5)));
    assert!(FrameStatus::decode(&mut &[3u8][..]).is_err());
    assert_eq!(FrameStatus::try_from(3), Err(Eip8141Error::InvalidStatus(3)));
    assert_eq!(ApprovalScope::try_from(4), Err(Eip8141Error::InvalidScope(4)));
    for flags in 0..=u8::MAX {
        let frame = Frame { flags, ..Default::default() };
        assert_eq!(u8::from(frame.allowed_scope()), flags & APPROVE_SCOPE_MASK);
        assert_eq!(frame.is_atomic_batch(), flags & ATOMIC_BATCH_FLAG != 0);
        assert_eq!(frame.has_reserved_flags(), flags >= 8);
    }
}

#[test]
fn target_resolution() {
    let sender = Address::repeat_byte(1);
    let mut frame = Frame::default();
    assert_eq!(frame.resolved_target(sender), sender);
    frame.target = Address::ZERO.into();
    assert_eq!(frame.resolved_target(sender), Address::ZERO);
}

#[cfg(feature = "borsh")]
#[test]
fn typed_fields_roundtrip_borsh() {
    for address in [FrameAddress::Empty, Address::ZERO.into(), Address::repeat_byte(1).into()] {
        let frame = Frame { target: address, ..Default::default() };
        assert_eq!(borsh::from_slice::<Frame>(&borsh::to_vec(&frame).unwrap()).unwrap(), frame);
    }
}

#[test]
fn frame_gas_decode_errors_identify_the_dimension() {
    let too_large = U256::from(u64::MAX) + U256::from(1);
    for (fields, reason) in [
        (
            vec![too_large, U256::ZERO],
            "invalid EIP-8141 frame format: execution gas exceeds 64 bits",
        ),
        (vec![U256::ZERO, too_large], "invalid EIP-8141 frame format: state gas exceeds 64 bits"),
    ] {
        let encoded = alloy_rlp::encode(fields);
        assert_eq!(
            FrameLimits::decode(&mut encoded.as_slice()),
            Err(alloy_rlp::Error::Custom(reason))
        );
    }
    roundtrip(FrameLimits { execution: u64::MAX, state: u64::MAX });
}

#[test]
fn fee_decode_errors_identify_the_field() {
    let mut too_large = vec![0; 33];
    too_large[0] = 1;
    for (index, reason) in
        ["EIP-8141 max fee exceeds 256 bits", "EIP-8141 max priority fee per gas exceeds 256 bits"]
            .into_iter()
            .enumerate()
    {
        let mut fields = vec![Bytes::new(); 2];
        fields[index] = Bytes::copy_from_slice(&too_large);
        let encoded = alloy_rlp::encode(fields);
        assert_eq!(
            TransactionFees::decode(&mut encoded.as_slice()),
            Err(alloy_rlp::Error::Custom(reason))
        );
    }
}

#[test]
fn bounded_fields_preserve_rlp_canonicality_and_list_boundaries() {
    for input in [
        hex!("80").as_slice(),
        hex!("c0").as_slice(),
        hex!("c180").as_slice(),
        hex!("c3808080").as_slice(),
    ] {
        assert!(FrameLimits::decode(&mut &*input).is_err());
    }
    // Noncanonical integer errors must not become field-bound errors.
    assert_eq!(
        FrameLimits::decode(&mut hex!("c382000180").as_slice()),
        Err(alloy_rlp::Error::LeadingZero)
    );
    assert_eq!(
        TransactionFees::decode(&mut hex!("c48200018080").as_slice()),
        Err(alloy_rlp::Error::LeadingZero)
    );
    for input in [
        hex!("80").as_slice(),
        hex!("c0").as_slice(),
        hex!("c180").as_slice(),
        hex!("c480808080").as_slice(),
    ] {
        assert!(TransactionFees::decode(&mut &*input).is_err());
    }
    let mut encoded = alloy_rlp::encode(FrameLimits { execution: 1, state: 2 });
    encoded.extend_from_slice(&alloy_rlp::encode(TransactionFees::default()));
    let mut input = encoded.as_slice();
    assert_eq!(FrameLimits::decode(&mut input), Ok(FrameLimits { execution: 1, state: 2 }));
    assert_eq!(TransactionFees::decode(&mut input), Ok(TransactionFees::default()));
    assert!(input.is_empty());
}

#[test]
fn fee_budget_precedes_priority_fee_in_the_wire_encoding() {
    let fees = TransactionFees { max_fee: U256::from(1), max_priority_fee_per_gas: U256::from(2) };
    assert_eq!(alloy_rlp::encode(fees), hex!("c20102"));
}
