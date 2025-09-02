// SPDX-FileCopyrightText: Copyright The arm-tzc Contributors.
// SPDX-License-Identifier: MIT OR Apache-2.0
use safe_mmio::field;
use safe_mmio::field_shared;
use safe_mmio::fields::ReadPureWrite;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

use crate::Error;
use crate::utils::*;

/// Wrapper structure to allow reading registers for a region. See also [`Tzc::region`][crate::Tzc::region].
pub struct TzcRegion<'regs> {
    pub(crate) regs: safe_mmio::SharedMmioPointer<'regs, RegionRegisters>,
}
/// Wrapper structure to allow reading and writing registers for a region. See also
/// [`Tzc::region_mut`][crate::Tzc::region_mut].
pub struct TzcRegionMut<'regs> {
    pub(crate) regs: safe_mmio::UniqueMmioPointer<'regs, RegionRegisters>,
    pub(crate) addresses_writable: bool,
}

#[derive(Debug, Clone, Eq, FromBytes, Immutable, IntoBytes, KnownLayout, PartialEq)]
pub(crate) struct RegionRegisters {
    /// 0x100 + (0x20 * n): Region base address low register.
    region_base_low: ReadPureWrite<u32>,
    /// 0x104 + (0x20 * n): Region base address high register.
    region_base_high: ReadPureWrite<u32>,
    /// 0x108 + (0x20 * n): Region top address low register.
    region_top_low: ReadPureWrite<u32>,
    /// 0x10C + (0x20 * n): Region top address high register.
    region_top_high: ReadPureWrite<u32>,
    /// 0x110 + (0x20 * n): Region attributes register.
    region_attributes: ReadPureWrite<RegionAttributesRegister>,
    /// 0x114 + (0x20 * n): Region ID access register.
    region_id_access: ReadPureWrite<RegionIDAccessRegister>,
    /// 0x118 + (0x20 * n) - 0x120 + (0x20 * n): reserved.
    reserved: [u32; 2],
}

#[derive(Debug, Clone, Eq, FromBytes, Immutable, IntoBytes, KnownLayout, PartialEq)]
/// Each region has a region attributes register which controls the permissions for Region 0 and, for all other regions,
/// the permissions and target filter region enables.
pub struct RegionAttributesRegister(u32);

impl RegionAttributesRegister {
    /// Creates a fresh value for a `RegionAttributesRegister`.
    ///
    /// - `write`: whether the region should allow write access from the Secure World.
    /// - `read`: whether the region should allow red access from the Secure World.
    /// - `filters`: the id of the filters to enable for this region.
    pub fn new(write: bool, read: bool, filters: &[usize]) -> Self {
        let mut s = Self(0);
        s.set_write_enabled(write);
        s.set_read_enabled(read);

        for f in filters {
            s.set_filter_status(*f, true)
        }

        s
    }

    /// Whether Secure writes are permitted in this region.
    pub fn is_write_enabled(&self) -> bool {
        get_bit(self.0, 31)
    }

    /// Secure global write enable. This control bit defines the permissions for the Secure writes in the region.
    pub fn set_write_enabled(&mut self, enabled: bool) {
        set_bit(&mut self.0, 31, enabled);
    }

    /// Whether Secure reads are permitted in this region.
    pub fn is_read_enabled(&self) -> bool {
        get_bit(self.0, 30)
    }

    /// Secure global read enable. This control bit defines the permissions for the Secure reads in the region.
    pub fn set_read_enabled(&mut self, enabled: bool) {
        set_bit(&mut self.0, 30, enabled);
    }

    /// Whether the filter `index` is enabled for this region.
    pub fn is_filter_enabled(&self, index: usize) -> Result<bool, Error> {
        assert!((0..4).contains(&index));

        Ok(get_bit(self.0, index))
    }

    /// Independently disables/enables the filter `index` for this region.
    ///
    /// When set HIGH, it enables the use of the current region programming for the associated filter. For Region 0 all
    /// bits are set HIGH and cannot be modified.
    pub fn set_filter_status(&mut self, index: usize, enabled: bool) {
        assert!((0..4).contains(&index));

        set_bit(&mut self.0, index, enabled);
    }
}

#[derive(Debug, Clone, Eq, FromBytes, Immutable, IntoBytes, KnownLayout, PartialEq)]
/// Each region has a region id access register which controls the Non-secure access based on the NSAID inputs.
pub struct RegionIDAccessRegister(u32);

impl RegionIDAccessRegister {
    /// Creates a new instance of `RegionIDAccessRegister`.
    ///
    /// - `writes`: all the NSA indexes that should be allowed to write into this region.
    /// - `reads`: all the NSA indexes that should be allowed to read into this region.
    pub fn new(writes: &[usize], reads: &[usize]) -> Self {
        let mut s = Self(0);

        for w in writes {
            s.set_write_enabled(*w, true);
        }

        for r in reads {
            s.set_read_enabled(*r, true);
        }

        s
    }

    /// Whether Non-secure write access with an the associated `NSAIDW<index>` are allowed to progress.
    pub fn is_write_enabled(&self, index: usize) -> bool {
        get_bit(self.0, index + 16)
    }

    /// Permits Non-secure write access to any access with the associated `NSAIDW<index>` value.
    pub fn set_write_enabled(&mut self, index: usize, enabled: bool) {
        set_bit(&mut self.0, index + 16, enabled);
    }

    /// Whether Non-secure read access with an the associated `NSAIDW<index>` are allowed to progress.
    pub fn is_read_enabled(&self, index: usize) -> bool {
        get_bit(self.0, index)
    }

    /// Permits Non-secure read access to any access with the associated `NSAIDW<index>` value.
    pub fn set_read_enabled(&mut self, index: usize, enabled: bool) {
        set_bit(&mut self.0, index, enabled);
    }
}

impl<'a> TzcRegion<'a> {
    /// Returns the base address for this region.
    pub fn region_base_address(&self) -> Result<u64, Error> {
        Ok(concatenate_address_parts(
            field_shared!(self.regs, region_base_low).read(),
            field_shared!(self.regs, region_base_high).read(),
        ))
    }

    /// Returns the top address for this region.
    pub fn region_top_address(&self) -> Result<u64, Error> {
        Ok(concatenate_address_parts(
            field_shared!(self.regs, region_top_low).read(),
            field_shared!(self.regs, region_top_high).read(),
        ))
    }

    /// Return the [`RegionAttributesRegister`] for this region.
    pub fn region_attributes(&self) -> Result<RegionAttributesRegister, Error> {
        Ok(field_shared!(self.regs, region_attributes).read())
    }

    /// Return the [`RegionIDAccessRegister`] for this region.
    pub fn region_id_access(&self) -> Result<RegionIDAccessRegister, Error> {
        Ok(field_shared!(self.regs, region_id_access).read())
    }
}

macro_rules! redeclare_fn {
    ($name:ident, $ret:ty) => {
        #[doc=concat!("See [TzcRegion::", stringify!($name), "].")]
        pub fn $name(&self) -> $ret {
            self.as_shared().$name()
        }
    };
}

impl<'a> TzcRegionMut<'a> {
    fn as_shared(&self) -> TzcRegion<'a> {
        TzcRegion { regs: *self.regs }
    }

    redeclare_fn!(region_base_address, Result<u64, Error>);
    redeclare_fn!(region_top_address, Result<u64, Error>);
    redeclare_fn!(region_attributes, Result<RegionAttributesRegister, Error>);
    redeclare_fn!(region_id_access, Result<RegionIDAccessRegister, Error>);

    /// Sets the base address for this region. This value cannot be written for Region 0, any call of this
    /// function with `index == 0` will result in an error.
    pub fn set_region_base_address(&mut self, address: u64) -> Result<(), Error> {
        if !self.addresses_writable {
            return Err(Error::AddressesAreReadOnly);
        }

        let (low, high) = split_address(address);
        field!(self.regs, region_base_low).write(low);
        field!(self.regs, region_base_high).write(high);

        Ok(())
    }

    /// Sets the top address for this region. This value cannot be written for Region 0 and attempting it will return an
    /// error.
    pub fn set_region_top_address(&mut self, address: u64) -> Result<(), Error> {
        if !self.addresses_writable {
            return Err(Error::AddressesAreReadOnly);
        }

        let (low, high) = split_address(address);
        field!(self.regs, region_top_low).write(low);
        field!(self.regs, region_top_high).write(high);

        Ok(())
    }

    /// Sets the [`RegionAttributesRegister`] for the region `index`.
    pub fn set_region_attributes(&mut self, value: RegionAttributesRegister) -> Result<(), Error> {
        field!(self.regs, region_attributes).write(value);
        Ok(())
    }

    /// Sets the [`RegionIDAccessRegister`] for the region `index`.
    pub fn set_region_id_access(&mut self, value: RegionIDAccessRegister) -> Result<(), Error> {
        field!(self.regs, region_id_access).write(value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{tests::FakeTZCRegisters, *};

    #[test]
    fn region_0_address() {
        let mut regs = FakeTZCRegisters::new();
        regs.reg_write(0x100, 0xbeef_0000);
        regs.reg_write(0x104, 0xdead);
        regs.reg_write(0x108, 0xdaed_0000);
        regs.reg_write(0x10c, 0xfeeb);

        let tzc = regs.tzc_for_test();
        assert_eq!(
            tzc.region(0).unwrap().region_base_address(),
            Ok(0xdead_beef_0000)
        );
        assert_eq!(
            tzc.region(0).unwrap().region_top_address(),
            Ok(0xfeeb_daed_0000)
        );
    }

    #[test]
    fn region_n_address() {
        let mut regs = FakeTZCRegisters::new();
        for i in 1..=8 {
            regs.reg_write(0x100 + i * 0x20, 0xabcd_0000);
            regs.reg_write(0x104 + i * 0x20, i as u32);
            regs.reg_write(0x108 + i * 0x20, 0xeffe_0000);
            regs.reg_write(0x10c + i * 0x20, i as u32 + 8);
        }

        let tzc = regs.tzc_for_test();
        for i in 1..=8 {
            assert_eq!(
                tzc.region(i).unwrap().region_base_address(),
                Ok((i as u64) << 32 | 0xabcd_0000)
            );
            assert_eq!(
                tzc.region(i).unwrap().region_top_address(),
                Ok((i as u64 + 8) << 32 | 0xeffe_0000)
            );
        }
    }

    #[test]
    fn region_n_write_address() {
        let mut regs = FakeTZCRegisters::new();
        let mut tzc = regs.tzc_for_test();
        for i in 1..=8 {
            let mut reg = tzc.region_mut(i).unwrap();

            reg.set_region_base_address((i << 32 | (i << 16)) as u64)
                .unwrap();

            reg.set_region_top_address((i << 36 | (i << 24)) as u64)
                .unwrap();
        }

        for i in 1..=8 {
            assert_eq!(regs.reg_read(0x100 + i * 0x20), (i as u32) << 16);
            assert_eq!(regs.reg_read(0x104 + i * 0x20), i as u32);
            assert_eq!(regs.reg_read(0x108 + i * 0x20), (i as u32) << 24);
            assert_eq!(regs.reg_read(0x10c + i * 0x20), (i << 4) as u32);
        }
    }

    #[test]
    fn region_0_write_address() {
        let mut regs = FakeTZCRegisters::new();
        let mut tzc = regs.tzc_for_test();

        assert_eq!(
            tzc.region_mut(0)
                .unwrap()
                .set_region_base_address(0xdead_beef_0000),
            Err(Error::AddressesAreReadOnly)
        );
        assert_eq!(
            tzc.region_mut(0)
                .unwrap()
                .set_region_top_address(0xdead_beef_0000),
            Err(Error::AddressesAreReadOnly)
        );
    }

    #[test]
    fn region_attributes() {
        let mut regs = FakeTZCRegisters::new();
        regs.reg_write(0x110, 0b0000_0000_0000_0000_0000_0000_0000_0101);
        regs.reg_write(0x130, 0b0100_0000_0000_0000_0000_0000_0000_0010);
        regs.reg_write(0x150, 0b1000_0000_0000_0000_0000_0000_0000_1111);
        regs.reg_write(0x170, 0b1100_0000_0000_0000_0000_0000_0000_0000);

        let tzc = regs.tzc_for_test();
        let att0 = tzc.region(0).unwrap().region_attributes().unwrap();
        let att1 = tzc.region(1).unwrap().region_attributes().unwrap();
        let att2 = tzc.region(2).unwrap().region_attributes().unwrap();
        let att3 = tzc.region(3).unwrap().region_attributes().unwrap();

        assert!(!att0.is_read_enabled());
        assert!(!att0.is_write_enabled());
        assert_eq!(att0.is_filter_enabled(0), Ok(true));
        assert_eq!(att0.is_filter_enabled(1), Ok(false));
        assert_eq!(att0.is_filter_enabled(2), Ok(true));
        assert_eq!(att0.is_filter_enabled(3), Ok(false));

        assert!(att1.is_read_enabled());
        assert!(!att1.is_write_enabled());
        assert_eq!(att1.is_filter_enabled(0), Ok(false));
        assert_eq!(att1.is_filter_enabled(1), Ok(true));
        assert_eq!(att1.is_filter_enabled(2), Ok(false));
        assert_eq!(att1.is_filter_enabled(3), Ok(false));

        assert!(!att2.is_read_enabled());
        assert!(att2.is_write_enabled());
        assert_eq!(att2.is_filter_enabled(0), Ok(true));
        assert_eq!(att2.is_filter_enabled(1), Ok(true));
        assert_eq!(att2.is_filter_enabled(2), Ok(true));
        assert_eq!(att2.is_filter_enabled(3), Ok(true));

        assert!(att3.is_read_enabled());
        assert!(att3.is_write_enabled());
        assert_eq!(att3.is_filter_enabled(0), Ok(false));
        assert_eq!(att3.is_filter_enabled(1), Ok(false));
        assert_eq!(att3.is_filter_enabled(2), Ok(false));
        assert_eq!(att3.is_filter_enabled(3), Ok(false));
    }

    #[test]
    fn set_region_attributes() {
        let mut regs = FakeTZCRegisters::new();
        regs.reg_write(0x110, 0b0000_0000_0000_0000_0000_0000_0000_0101);
        regs.reg_write(0x130, 0b0100_0000_0000_0000_0000_0000_0000_0010);

        let mut tzc = regs.tzc_for_test();

        let mut reg0 = tzc.region_mut(0).unwrap();
        let mut att0 = reg0.region_attributes().unwrap();
        att0.set_write_enabled(true);
        att0.set_filter_status(0, false);
        reg0.set_region_attributes(att0).unwrap();

        let mut reg1 = tzc.region_mut(1).unwrap();
        let mut att1 = reg1.region_attributes().unwrap();
        att1.set_read_enabled(false);
        att1.set_filter_status(1, false);
        reg1.set_region_attributes(att1).unwrap();

        let att2 = RegionAttributesRegister::new(true, true, &[0, 1, 2, 3]);
        tzc.region_mut(2)
            .unwrap()
            .set_region_attributes(att2)
            .unwrap();
        assert_eq!(
            regs.reg_read(0x110),
            0b1000_0000_0000_0000_0000_0000_0000_0100
        );
        assert_eq!(
            regs.reg_read(0x130),
            0b0000_0000_0000_0000_0000_0000_0000_0000
        );
        assert_eq!(
            regs.reg_read(0x150),
            0b1100_0000_0000_0000_0000_0000_0000_1111
        );
    }

    #[test]
    fn region_id_access() {
        let mut regs = FakeTZCRegisters::new();
        regs.reg_write(0x114, 0b1000_0000_0000_0001_0000_0000_0011_1000);
        regs.reg_write(0x134, 0b1111_1111_1111_1111_0000_0000_0000_0000);

        let tzc = regs.tzc_for_test();

        let rid0 = tzc.region(0).unwrap().region_id_access().unwrap();
        let rid1 = tzc.region(1).unwrap().region_id_access().unwrap();

        for i in 0..16 {
            assert_eq!(rid0.is_read_enabled(i), (3..=5).contains(&i));
            assert_eq!(rid0.is_write_enabled(i), [0, 15].contains(&i));
            assert!(!rid1.is_read_enabled(i));
            assert!(rid1.is_write_enabled(i));
        }
    }

    #[test]
    fn set_region_id_access() {
        let mut regs = FakeTZCRegisters::new();
        regs.reg_write(0x134, 0b1000_0000_0000_0001_0000_0000_0011_1000);
        let mut tzc = regs.tzc_for_test();

        let mut rid0 = tzc.region(0).unwrap().region_id_access().unwrap();
        rid0.set_read_enabled(13, true);
        rid0.set_read_enabled(14, true);
        rid0.set_read_enabled(15, true);
        rid0.set_write_enabled(0, true);
        rid0.set_write_enabled(1, true);
        tzc.region_mut(0)
            .unwrap()
            .set_region_id_access(rid0)
            .unwrap();

        let mut rid1 = tzc.region(1).unwrap().region_id_access().unwrap();
        rid1.set_read_enabled(3, false);
        rid1.set_read_enabled(4, false);
        rid1.set_read_enabled(6, true);
        rid1.set_write_enabled(0, false);
        tzc.region_mut(1)
            .unwrap()
            .set_region_id_access(rid1)
            .unwrap();

        let rid2 = RegionIDAccessRegister::new(&[1, 2, 3], &[14, 15]);
        tzc.region_mut(2)
            .unwrap()
            .set_region_id_access(rid2)
            .unwrap();

        assert_eq!(
            regs.reg_read(0x114),
            0b0000_0000_0000_0011_1110_0000_0000_0000
        );

        assert_eq!(
            regs.reg_read(0x134),
            0b1000_0000_0000_0000_0000_0000_0110_0000
        );

        assert_eq!(
            regs.reg_read(0x154),
            0b0000_0000_0000_1110_1100_0000_0000_0000,
        );
    }
}
