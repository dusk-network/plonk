// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.
//
// Copyright (c) DUSK NETWORK. All rights reserved.

//! Checked RKYV deserialization of PLONK values.
//!
//! For PLONK proofs, `rkyv::check_archived_root` alone no longer establishes
//! all point and scalar invariants. Use [`from_bytes`] or call
//! [`CheckedDeserialize::deserialize_checked`] on a structurally checked
//! archived proof. Archive layouts and serialization are unchanged.
//!
//! `Proof` uses [`CheckedDeserialize`] because RKYV 0.7's generic vector and
//! boxed-slice decoders leak partially initialized allocations on element
//! errors. This module decodes those collections using owned Rust values.
//! For a downstream archive containing PLONK values, implement
//! [`CheckedDeserialize`] for the archived envelope and call it on its fields.
//! This checks the invariants implemented by those decoders.
//!
//! With `alloc`, `PublicParameters` still uses its existing RKYV byte checks
//! for semantic validation. Load it with `rkyv::from_bytes`, or require
//! `rkyv::check_archived_root` to succeed before deserializing it.

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
use alloc::sync::Arc;
#[cfg(feature = "alloc")]
use alloc::{boxed::Box, rc::Rc, vec::Vec};

use bytecheck::CheckBytes;
use dusk_bls12_381::BlsScalar;
use rkyv::{Archive, Archived, Deserialize, Infallible};

#[cfg(feature = "alloc")]
use crate::fft::EvaluationDomain;
#[cfg(feature = "alloc")]
use crate::proof_system::Proof;
#[cfg(feature = "alloc")]
use crate::proof_system::widget::alloc::{ArchivedProverKey, ProverKey};
#[cfg(feature = "alloc")]
use crate::proof_system::widget::prover_key_pairs;
#[cfg(feature = "alloc")]
use crate::proof_system::widget::{ArchivedVerifierKey, VerifierKey};

/// An archive that is structurally malformed or violates PLONK invariants.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InvalidArchive;

impl core::fmt::Display for InvalidArchive {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid archived PLONK value")
    }
}

impl core::error::Error for InvalidArchive {}

#[derive(Debug, Default)]
pub(crate) struct Deserializer;

impl rkyv::Fallible for Deserializer {
    type Error = InvalidArchive;
}

/// Converts a structurally checked archive into an owned value.
///
/// Implementations must validate the invariants of the values they construct.
/// Decode fallible fields into owned values so that errors drop any partial
/// result. RKYV 0.7's generic `Deserialize` for vectors and boxed slices does
/// not drop partially decoded elements on error.
pub trait CheckedDeserialize<T> {
    /// Validate and decode this archived value.
    fn deserialize_checked(&self) -> Result<T, InvalidArchive>;
}

/// Check archive structure, then decode with [`CheckedDeserialize`].
///
/// With `alloc`, this also supports vectors and boxed slices of checked
/// values, as well as `Rc<Proof>` and `Arc<Proof>` (where supported). Each
/// shared pointer is reconstructed independently.
pub fn from_bytes<'a, T>(bytes: &'a [u8]) -> Result<T, InvalidArchive>
where
    T: Archive,
    Archived<T>: 'a
        + CheckBytes<rkyv::validation::validators::DefaultValidator<'a>>
        + CheckedDeserialize<T>,
{
    rkyv::check_archived_root::<T>(bytes)
        .map_err(|_| InvalidArchive)?
        .deserialize_checked()
}

#[cfg(feature = "alloc")]
impl<A, T> CheckedDeserialize<Vec<T>> for rkyv::vec::ArchivedVec<A>
where
    A: CheckedDeserialize<T>,
{
    fn deserialize_checked(&self) -> Result<Vec<T>, InvalidArchive> {
        self.iter()
            .map(CheckedDeserialize::deserialize_checked)
            .collect()
    }
}

#[cfg(feature = "alloc")]
impl<A, T> CheckedDeserialize<Box<[T]>> for rkyv::boxed::ArchivedBox<[A]>
where
    A: CheckedDeserialize<T>,
{
    fn deserialize_checked(&self) -> Result<Box<[T]>, InvalidArchive> {
        self.get()
            .iter()
            .map(CheckedDeserialize::deserialize_checked)
            .collect::<Result<Vec<_>, _>>()
            .map(Vec::into_boxed_slice)
    }
}

#[cfg(feature = "alloc")]
impl CheckedDeserialize<Rc<Proof>> for Archived<Rc<Proof>> {
    fn deserialize_checked(&self) -> Result<Rc<Proof>, InvalidArchive> {
        self.get().deserialize_checked().map(Rc::new)
    }
}

#[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
impl CheckedDeserialize<Arc<Proof>> for Archived<Arc<Proof>> {
    fn deserialize_checked(&self) -> Result<Arc<Proof>, InvalidArchive> {
        self.get().deserialize_checked().map(Arc::new)
    }
}

/// Copies a structurally checked archived value.
pub(crate) fn unarchive<T>(archived: &Archived<T>) -> T
where
    T: Archive,
    Archived<T>: Deserialize<T, Infallible>,
{
    match archived.deserialize(&mut Infallible) {
        Ok(value) => value,
        Err(never) => match never {},
    }
}

/// Read a scalar only if its limbs are below the modulus.
pub(crate) fn checked_scalar(
    scalar: &Archived<BlsScalar>,
) -> Result<BlsScalar, InvalidArchive> {
    let scalar: BlsScalar = unarchive(scalar);
    // Adding zero subtracts the modulus from limbs at or above it.
    if (scalar + BlsScalar::zero()).internal_repr() != scalar.internal_repr() {
        return Err(InvalidArchive);
    }
    Ok(scalar)
}

/// Whether all `scalars` are canonical.
#[cfg(feature = "alloc")]
pub(crate) fn scalars_are_canonical(scalars: &[Archived<BlsScalar>]) -> bool {
    crate::util::all_parallel(scalars, |scalar| checked_scalar(scalar).is_ok())
}

// The byte encoding stores each shared selector once, so archived copies must
// agree as well.
#[cfg(feature = "alloc")]
impl CheckedDeserialize<VerifierKey> for ArchivedVerifierKey {
    fn deserialize_checked(&self) -> Result<VerifierKey, InvalidArchive> {
        let deserializer = &mut Deserializer;
        let key = VerifierKey {
            n: self.n.deserialize(deserializer)?,
            arithmetic: self.arithmetic.deserialize(deserializer)?,
            logic: self.logic.deserialize(deserializer)?,
            range: self.range.deserialize(deserializer)?,
            fixed_base: self.fixed_base.deserialize(deserializer)?,
            variable_base: self.variable_base.deserialize(deserializer)?,
            permutation: self.permutation.deserialize(deserializer)?,
        };
        if key.logic.q_c != key.arithmetic.q_c
            || key.fixed_base.q_l != key.arithmetic.q_l
            || key.fixed_base.q_r != key.arithmetic.q_r
        {
            return Err(InvalidArchive);
        }
        Ok(key)
    }
}

#[cfg(feature = "alloc")]
impl CheckedDeserialize<ProverKey> for ArchivedProverKey {
    fn deserialize_checked(&self) -> Result<ProverKey, InvalidArchive> {
        let (n, domain) = check_prover_key_shape(self)?;
        let deserializer = &mut Deserializer;
        let key = ProverKey {
            n,
            arithmetic: self.arithmetic.deserialize(deserializer)?,
            logic: self.logic.deserialize(deserializer)?,
            range: self.range.deserialize(deserializer)?,
            fixed_base: self.fixed_base.deserialize(deserializer)?,
            variable_base: self.variable_base.deserialize(deserializer)?,
            permutation: self.permutation.deserialize(deserializer)?,
            v_h_coset_8n: self.v_h_coset_8n.deserialize(deserializer)?,
        };
        if !prover_key_is_valid(&key, &domain) {
            return Err(InvalidArchive);
        }
        Ok(key)
    }
}

/// Check sizes and domains before deserializing any of the key's vectors.
#[cfg(feature = "alloc")]
fn check_prover_key_shape(
    key: &ArchivedProverKey,
) -> Result<(usize, EvaluationDomain), InvalidArchive> {
    let n = unarchive::<usize>(&key.n);
    let domain = n
        .checked_mul(8)
        .filter(|size| size.is_power_of_two())
        .and_then(|size| EvaluationDomain::new(size).ok())
        .ok_or(InvalidArchive)?;

    // The archive includes shared selector copies omitted from the byte format.
    let pairs_fit = prover_key_pairs!(key, &)
        .into_iter()
        .chain([
            &key.logic.q_c,
            &key.fixed_base.q_l,
            &key.fixed_base.q_r,
            &key.fixed_base.q_c,
        ])
        .all(|(poly, evals)| {
            poly.coeffs().len() <= n && evals.matches_domain(&domain)
        });
    if !pairs_fit
        || !key.permutation.linear_evaluations.matches_domain(&domain)
        || !key.v_h_coset_8n.matches_domain(&domain)
    {
        return Err(InvalidArchive);
    }
    Ok((n, domain))
}

/// Verify cached evaluations and shared selectors after decoding the key.
#[cfg(feature = "alloc")]
fn prover_key_is_valid(key: &ProverKey, domain: &EvaluationDomain) -> bool {
    let (arithmetic, fixed_base, permutation) =
        (&key.arithmetic, &key.fixed_base, &key.permutation);
    crate::util::all_parallel(&prover_key_pairs!(key, &), |(poly, evals)| {
        domain.matches_coset_evaluations(poly, evals.evals.iter().copied())
    }) && key.logic.q_c == arithmetic.q_c
        && fixed_base.q_l == arithmetic.q_l
        && fixed_base.q_r == arithmetic.q_r
        && fixed_base.q_c == arithmetic.q_c
        && domain.matches_linear_poly_over_coset(
            permutation.linear_evaluations.evals.iter().copied(),
        )
        && domain.matches_vanishing_poly_over_coset(
            key.n as u64,
            key.v_h_coset_8n.evals.iter().copied(),
        )
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use dusk_bls12_381::G1Affine;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use rkyv::AlignedVec;

    use super::*;
    use crate::fft::{Evaluations, Polynomial};
    use crate::prelude::*;
    use crate::proof_system::proof::ArchivedProof;
    use crate::proof_system::{ProverKey, VerifierKey};

    impl CheckedDeserialize<Polynomial> for Archived<Polynomial> {
        fn deserialize_checked(&self) -> Result<Polynomial, InvalidArchive> {
            self.deserialize(&mut Deserializer)
        }
    }

    impl CheckedDeserialize<Evaluations> for Archived<Evaluations> {
        fn deserialize_checked(&self) -> Result<Evaluations, InvalidArchive> {
            self.deserialize(&mut Deserializer)
        }
    }

    #[derive(Default)]
    struct TestCircuit;

    impl Circuit for TestCircuit {
        fn circuit(&self, composer: &mut Composer) -> Result<(), Error> {
            let a = composer.append_witness(BlsScalar::from(3));
            let b = composer.append_witness(BlsScalar::from(5));
            let c = composer.gate_mul(Constraint::new().mult(1).a(a).b(b));
            // Sets q_l and q_r, which keys store more than once.
            composer.gate_add(Constraint::new().left(1).right(1).a(a).b(b));
            composer.assert_equal_constant(c, BlsScalar::from(15), None);
            composer.component_range_bits::<8>(a);
            Ok(())
        }
    }

    const P: [u64; 6] = [
        0xb9fe_ffff_ffff_aaab,
        0x1eab_fffe_b153_ffff,
        0x6730_d2a0_f6b0_f624,
        0x6477_4b84_f385_12bf,
        0x4b1b_a7b6_434b_acd7,
        0x1a01_11ea_397f_e69a,
    ];
    const R: [u64; 4] = [
        0xffff_ffff_0000_0001,
        0x53bd_a402_fffe_5bfe,
        0x3339_d808_09a1_d805,
        0x73ed_a753_299d_7d48,
    ];

    /// Adds `modulus` to little-endian limbs: the same value, non-canonical.
    fn add_modulus(bytes: &mut [u8], modulus: &[u64]) {
        let mut carry = 0;
        for (limb, m) in bytes.chunks_mut(8).zip(modulus) {
            let value = u64::from_le_bytes(limb.try_into().unwrap()) as u128
                + *m as u128
                + carry;
            limb.copy_from_slice(&(value as u64).to_le_bytes());
            carry = value >> 64;
        }
    }

    fn archive<T>(value: &T) -> AlignedVec
    where
        T: rkyv::Serialize<rkyv::ser::serializers::AllocSerializer<256>>,
    {
        rkyv::to_bytes::<_, 256>(value).unwrap()
    }

    fn inspect_test_archive<T: Archive, R>(
        bytes: &AlignedVec,
        inspect: impl FnOnce(&Archived<T>) -> R,
    ) -> R {
        // The aligned fixtures are serialized as T. Mutations only change
        // fixed-size integer fields and preserve valid layouts and pointers.
        // Skipping byte checks lets tests reach the semantic decoder directly.
        inspect(unsafe { rkyv::archived_root::<T>(bytes) })
    }

    /// Returns the offset of the archived field `at` selects.
    fn offset<T: Archive>(
        bytes: &AlignedVec,
        at: impl FnOnce(&Archived<T>) -> *const u8,
    ) -> usize {
        inspect_test_archive::<T, _>(bytes, at) as usize
            - bytes.as_ptr() as usize
    }

    fn checks<T: Archive>(bytes: &[u8]) -> bool
    where
        Archived<T>: for<'a> CheckBytes<
                rkyv::validation::validators::DefaultValidator<'a>,
            > + CheckedDeserialize<T>,
    {
        from_bytes::<T>(bytes).is_ok()
    }

    fn compiled() -> (Prover, Proof) {
        let mut rng = StdRng::seed_from_u64(981);
        let pp = PublicParameters::setup(1 << 6, &mut rng).unwrap();
        let (prover, _) =
            Compiler::compile::<TestCircuit>(&pp, b"archive").unwrap();
        let (proof, _) = prover.prove(&mut rng, &TestCircuit).unwrap();
        (prover, proof)
    }

    #[test]
    fn archived_proofs_reject_invalid_elements() {
        let (_, proof) = compiled();
        let bytes = archive(&proof);
        assert_eq!(from_bytes::<Proof>(&bytes).unwrap(), proof);

        let a_comm = offset::<Proof>(&bytes, |p: &ArchivedProof| {
            core::ptr::addr_of!(p.a_comm).cast()
        });
        let point = proof.a_comm.0.to_raw_bytes();
        let outside_subgroup = (1u8..)
            .filter_map(|x| {
                let mut compressed = [0u8; 48];
                compressed[0] = 0x80;
                compressed[47] = x;
                Option::<G1Affine>::from(G1Affine::from_compressed_unchecked(
                    &compressed,
                ))
            })
            .find(|p| !bool::from(p.is_torsion_free()))
            .unwrap()
            .to_raw_bytes();
        let identity = G1Affine::identity().to_raw_bytes();

        let mut unreduced = point;
        add_modulus(&mut unreduced[..48], &P);
        let mut off_curve = point;
        off_curve[48] ^= 1;
        let mut flag = identity;
        flag[96] = 2;
        let mut identity_coordinates = identity;
        identity_coordinates[0] = 1;

        for raw in [
            unreduced,
            off_curve,
            outside_subgroup,
            flag,
            identity_coordinates,
        ] {
            let mut bytes = bytes.clone();
            bytes[a_comm..a_comm + G1Affine::RAW_SIZE].copy_from_slice(&raw);
            assert!(!checks::<Proof>(&bytes));
            inspect_test_archive::<Proof, _>(&bytes, |proof| {
                assert!(proof.deserialize_checked().is_err());
            });
        }

        let a_eval = offset::<Proof>(&bytes, |p: &ArchivedProof| {
            core::ptr::addr_of!(p.evaluations.a_eval).cast()
        });
        let mut unreduced = bytes.clone();
        add_modulus(&mut unreduced[a_eval..a_eval + 32], &R);
        assert!(!checks::<Proof>(&unreduced));
        inspect_test_archive::<Proof, _>(&unreduced, |proof| {
            assert!(proof.deserialize_checked().is_err());
        });
    }

    #[test]
    fn nested_archives_preserve_semantic_validation() {
        #[derive(Archive, rkyv::Serialize)]
        #[archive_attr(derive(CheckBytes))]
        struct WrappedProof {
            proof: Proof,
        }
        impl CheckedDeserialize<WrappedProof> for ArchivedWrappedProof {
            fn deserialize_checked(
                &self,
            ) -> Result<WrappedProof, InvalidArchive> {
                Ok(WrappedProof {
                    proof: self.proof.deserialize_checked()?,
                })
            }
        }

        let (_, proof) = compiled();
        let mut bytes = archive(&WrappedProof {
            proof: proof.clone(),
        });
        assert_eq!(from_bytes::<WrappedProof>(&bytes).unwrap().proof, proof);

        let at = offset::<WrappedProof>(&bytes, |wrapped| {
            core::ptr::addr_of!(wrapped.proof.a_comm).cast()
        });
        let mut off_curve = G1Affine::identity().to_raw_bytes();
        off_curve[G1Affine::RAW_SIZE - 1] = 0;
        bytes[at..at + G1Affine::RAW_SIZE].copy_from_slice(&off_curve);
        // Dependency features may reject the point during byte checking.
        assert!(from_bytes::<WrappedProof>(&bytes).is_err());
    }

    #[test]
    fn proof_archives_decode_collections_and_shared_pointers() {
        let (_, proof) = compiled();
        let proofs = vec![proof.clone(), proof.clone()];
        let mut bytes = archive(&proofs);
        assert_eq!(from_bytes::<Vec<Proof>>(&bytes).unwrap(), proofs);
        let last = offset::<Vec<Proof>>(&bytes, |proofs| {
            core::ptr::addr_of!(proofs[1].a_comm).cast()
        });
        let mut off_curve = G1Affine::identity().to_raw_bytes();
        off_curve[G1Affine::RAW_SIZE - 1] = 0;
        bytes[last..last + G1Affine::RAW_SIZE].copy_from_slice(&off_curve);
        assert!(!checks::<Vec<Proof>>(&bytes));

        let proofs = proofs.into_boxed_slice();
        assert_eq!(
            from_bytes::<Box<[Proof]>>(&archive(&proofs)).unwrap(),
            proofs
        );
        assert_eq!(
            *from_bytes::<Rc<Proof>>(&archive(&Rc::new(proof.clone())))
                .unwrap(),
            proof
        );
        #[cfg(target_has_atomic = "ptr")]
        assert_eq!(
            *from_bytes::<Arc<Proof>>(&archive(&Arc::new(proof.clone())))
                .unwrap(),
            proof
        );
    }

    #[test]
    fn rejected_archive_collections_drop_partial_results() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        static DROPPED: AtomicUsize = AtomicUsize::new(0);

        #[derive(Archive, rkyv::Serialize)]
        #[archive_attr(derive(CheckBytes))]
        struct Element(bool);

        impl Drop for Element {
            fn drop(&mut self) {
                DROPPED.fetch_add(1, Ordering::Relaxed);
            }
        }

        impl CheckedDeserialize<Element> for ArchivedElement {
            fn deserialize_checked(&self) -> Result<Element, InvalidArchive> {
                if self.0 {
                    Ok(Element(true))
                } else {
                    Err(InvalidArchive)
                }
            }
        }

        let batch = vec![Element(true), Element(false)];
        assert!(!checks::<Vec<Element>>(&archive(&batch)));
        assert_eq!(DROPPED.load(Ordering::Relaxed), 1);
        let batch = batch.into_boxed_slice();
        assert!(!checks::<Box<[Element]>>(&archive(&batch)));
        assert_eq!(DROPPED.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn archived_verifier_keys_share_selectors() {
        let (prover, _) = compiled();
        let key = prover.verifier_key;
        let bytes = archive(&key);
        assert_eq!(from_bytes::<VerifierKey>(&bytes).unwrap(), key);

        let copies: [fn(&Archived<VerifierKey>) -> *const u8; 3] = [
            |k| core::ptr::addr_of!(k.logic.q_c).cast(),
            |k| core::ptr::addr_of!(k.fixed_base.q_l).cast(),
            |k| core::ptr::addr_of!(k.fixed_base.q_r).cast(),
        ];
        for copy in copies {
            let mut bytes = bytes.clone();
            let at = offset::<VerifierKey>(&bytes, copy);
            bytes[at..at + G1Affine::RAW_SIZE]
                .copy_from_slice(&key.arithmetic.q_m.0.to_raw_bytes());
            // Both points are valid. The PLONK selector invariant is checked
            // during conversion, even with dependency semantic checks enabled.
            assert!(rkyv::check_archived_root::<VerifierKey>(&bytes).is_ok());
            assert!(!checks::<VerifierKey>(&bytes));
        }
    }

    #[test]
    fn prover_keys_reject_polynomials_over_degree() {
        let (prover, _) = compiled();
        let mut key = prover.prover_key;
        // One coefficient too many, with matching coset evaluations.
        let domain = key.arithmetic.q_m.1.domain();
        let poly = Polynomial::from_coefficients_vec(vec![
            BlsScalar::one();
            key.n + 1
        ]);
        let evals =
            Evaluations::from_vec_and_domain(domain.coset_fft(&poly), domain);
        key.arithmetic.q_m = (poly, evals);

        assert!(!checks::<ProverKey>(&archive(&key)));
        assert!(ProverKey::from_slice(&key.to_var_bytes()).is_err());
    }

    #[test]
    fn archived_prover_keys_need_a_power_of_two_size() {
        // Every pair holds the constant one, which fits any `n`, so only the
        // size rule separates the two keys.
        let archive_for = |n: usize| {
            let mut key = compiled().0.prover_key;
            let domain = EvaluationDomain::new(8 * n).unwrap();
            let one = Polynomial::from_coefficients_vec(vec![BlsScalar::one()]);
            let evals = domain.coset_fft(&one);
            let pair = (one, Evaluations::from_vec_and_domain(evals, domain));
            for slot in prover_key_pairs!(key, &mut) {
                *slot = pair.clone();
            }
            for slot in [
                &mut key.logic.q_c,
                &mut key.fixed_base.q_l,
                &mut key.fixed_base.q_r,
                &mut key.fixed_base.q_c,
            ] {
                *slot = pair.clone();
            }
            let linear =
                domain.coset_fft(&[BlsScalar::zero(), BlsScalar::one()]);
            key.permutation.linear_evaluations =
                Evaluations::from_vec_and_domain(linear, domain);
            key.v_h_coset_8n =
                domain.compute_vanishing_poly_over_coset(n as u64);
            key.n = n;
            archive(&key)
        };
        assert!(checks::<ProverKey>(&archive_for(4)));
        // `8 * 3` rounds up to the same size-32 domain.
        assert!(!checks::<ProverKey>(&archive_for(3)));
    }

    #[test]
    fn archived_prover_keys_check_shape_before_decoding_vectors() {
        let mut key = compiled().0.prover_key;
        let assert_bad_shape = |key: &ProverKey| {
            let bytes = archive(key);
            // Byte checking succeeds because the vectors are structurally
            // sound.
            let archived =
                rkyv::check_archived_root::<ProverKey>(&bytes).unwrap();
            assert!(check_prover_key_shape(archived).is_err());
            assert!(!checks::<ProverKey>(&bytes));
        };

        let n = key.n;
        for invalid_n in [0, 1 << 29] {
            // 8n is zero or exceeds the supported evaluation domain size.
            key.n = invalid_n;
            assert_bad_shape(&key);
        }
        key.n = n;

        // A late vector has the correct domain but the wrong length.
        let last = key.v_h_coset_8n.evals.pop().unwrap();
        assert_bad_shape(&key);
        key.v_h_coset_8n.evals.push(last);

        // A shared selector copy has the right length but the wrong domain.
        let evals = &mut key.fixed_base.q_c.1;
        let mut domain = evals.domain();
        domain.group_gen = BlsScalar::zero();
        *evals = Evaluations::from_vec_and_domain(
            core::mem::take(&mut evals.evals),
            domain,
        );
        assert_bad_shape(&key);
    }

    #[test]
    fn archived_prover_keys_match_their_decoder() {
        let (prover, _) = compiled();
        let key = prover.prover_key;
        let bytes = archive(&key);
        assert_eq!(from_bytes::<ProverKey>(&bytes).unwrap(), key);

        let mutated = |at: fn(&Archived<ProverKey>) -> *const u8,
                       mutate: &dyn Fn(&mut [u8])| {
            let mut bytes = bytes.clone();
            let at = offset::<ProverKey>(&bytes, at);
            mutate(&mut bytes[at..]);
            checks::<ProverKey>(&bytes)
        };
        let replace = |scalar: BlsScalar| {
            move |bytes: &mut [u8]| {
                for (limb, value) in
                    bytes.chunks_mut(8).zip(scalar.internal_repr())
                {
                    limb.copy_from_slice(&value.to_le_bytes());
                }
            }
        };
        let two = replace(BlsScalar::from(2));

        // Halving the size leaves evaluations off the domain.
        let n = key.n;
        assert!(!mutated(|k| core::ptr::addr_of!(k.n).cast(), &|bytes| {
            bytes[..4].copy_from_slice(&(n as u32 / 2).to_le_bytes())
        }));
        // Check the standalone leaf decoders too, since dependency byte
        // checks reject noncanonical scalars before reaching them.
        let mut unreduced = bytes.clone();
        let at = offset::<ProverKey>(&unreduced, |key| {
            key.arithmetic.q_m.0.coeffs().as_ptr().cast()
        });
        add_modulus(&mut unreduced[at..at + 32], &R);
        assert!(!checks::<ProverKey>(&unreduced));
        inspect_test_archive::<ProverKey, _>(&unreduced, |key| {
            let result: Result<Polynomial, _> =
                key.arithmetic.q_m.0.deserialize(&mut Deserializer);
            assert!(result.is_err());
        });

        let mut unreduced = bytes.clone();
        let at = offset::<ProverKey>(&unreduced, |key| {
            key.arithmetic.q_m.1.evals.as_ptr().cast()
        });
        add_modulus(&mut unreduced[at..at + 32], &R);
        assert!(!checks::<ProverKey>(&unreduced));
        inspect_test_archive::<ProverKey, _>(&unreduced, |key| {
            assert!(key.arithmetic.q_m.1.deserialize_checked().is_err());
        });
        type At = fn(&Archived<ProverKey>) -> *const u8;
        // The shared selector copies, each after the evaluations of its
        // arithmetic copy.
        let copies: [(At, At, At); 4] = [
            (
                |k| k.arithmetic.q_c.1.evals.as_ptr().cast(),
                |k| k.logic.q_c.0.coeffs().as_ptr().cast(),
                |k| k.logic.q_c.1.evals.as_ptr().cast(),
            ),
            (
                |k| k.arithmetic.q_l.1.evals.as_ptr().cast(),
                |k| k.fixed_base.q_l.0.coeffs().as_ptr().cast(),
                |k| k.fixed_base.q_l.1.evals.as_ptr().cast(),
            ),
            (
                |k| k.arithmetic.q_r.1.evals.as_ptr().cast(),
                |k| k.fixed_base.q_r.0.coeffs().as_ptr().cast(),
                |k| k.fixed_base.q_r.1.evals.as_ptr().cast(),
            ),
            (
                |k| k.arithmetic.q_c.1.evals.as_ptr().cast(),
                |k| k.fixed_base.q_c.0.coeffs().as_ptr().cast(),
                |k| k.fixed_base.q_c.1.evals.as_ptr().cast(),
            ),
        ];
        // Coset evaluations that no longer match their polynomial, for every
        // selector and sigma. A shared selector changes in each stored copy,
        // so that only the coset check can reject it.
        for i in 0..prover_key_pairs!(key, &).len() {
            let mut bytes = bytes.clone();
            let at = offset::<ProverKey>(&bytes, |k| {
                prover_key_pairs!(k, &)[i].1.evals.as_ptr().cast()
            });
            two(&mut bytes[at..]);
            for &(arithmetic, _, evals) in &copies {
                if offset::<ProverKey>(&bytes, arithmetic) == at {
                    let at = offset::<ProverKey>(&bytes, evals);
                    two(&mut bytes[at..]);
                }
            }
            assert!(!checks::<ProverKey>(&bytes));
        }
        // Shared selector copies that disagree, in coefficients or
        // evaluations.
        assert!(
            [
                &key.arithmetic.q_c,
                &key.arithmetic.q_l,
                &key.arithmetic.q_r
            ]
            .iter()
            .all(|(poly, _)| poly.len() > 1)
        );
        for (_, coeffs, evals) in copies {
            assert!(!mutated(coeffs, &two));
            assert!(!mutated(evals, &two));
        }
        // Cached evaluations that disagree with the domain.
        assert!(!mutated(
            |k| k.permutation.linear_evaluations.evals.as_ptr().cast(),
            &two,
        ));
        assert!(!mutated(|k| k.v_h_coset_8n.evals.as_ptr().cast(), &two));
    }
}
