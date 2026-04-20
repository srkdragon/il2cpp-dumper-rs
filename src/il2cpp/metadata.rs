use super::structures::*;
use crate::error::{Error, Result};
use crate::io::BinaryStream;
use std::collections::HashMap;

pub const METADATA_MAGIC: u32 = 0xFAB11BAF;

pub struct Metadata {
    pub stream: BinaryStream,
    pub version: f64,
    pub header: Il2CppGlobalMetadataHeader,
    pub unity_version: Option<UnityVersion>,

    pub image_defs: Vec<Il2CppImageDefinition>,
    pub assembly_defs: Vec<Il2CppAssemblyDefinition>,
    pub type_defs: Vec<Il2CppTypeDefinition>,
    pub method_defs: Vec<Il2CppMethodDefinition>,
    pub parameter_defs: Vec<Il2CppParameterDefinition>,
    pub field_defs: Vec<Il2CppFieldDefinition>,
    pub property_defs: Vec<Il2CppPropertyDefinition>,
    pub event_defs: Vec<Il2CppEventDefinition>,
    pub generic_containers: Vec<Il2CppGenericContainer>,
    pub generic_parameters: Vec<Il2CppGenericParameter>,
    pub string_literals: Vec<Il2CppStringLiteral>,
    pub field_refs: Vec<Il2CppFieldRef>,

    pub interface_indices: Vec<i32>,
    pub interface_offsets: Vec<Il2CppInterfaceOffset>,
    pub nested_type_indices: Vec<i32>,
    pub constraint_indices: Vec<i32>,
    pub vtable_methods: Vec<u32>,
    pub type_inline_arrays: Vec<Il2CppInlineArrayLength>,
    pub referenced_assemblies: Vec<i32>,
    pub type_definition_sizes: Vec<Il2CppTypeDefinitionSizes>,

    pub attribute_type_ranges: Vec<Il2CppCustomAttributeTypeRange>,
    pub attribute_types: Vec<i32>,
    pub attribute_data_ranges: Vec<Il2CppCustomAttributeDataRange>,

    pub metadata_usage_dic: HashMap<u32, HashMap<u32, u32>>,
    pub metadata_usages_count: usize,

    field_default_values: HashMap<i32, Il2CppFieldDefaultValue>,
    param_default_values: HashMap<i32, Il2CppParameterDefaultValue>,
    attribute_type_ranges_dic: HashMap<usize, HashMap<u32, usize>>,
    string_cache: HashMap<i32, String>,
    pub rgctx_entries: Vec<Il2CppRGCTXDefinition>,

    pub type_def_offset_to_index: HashMap<u64, usize>,
    pub generic_param_offset_to_index: HashMap<u64, usize>,
}

impl Metadata {
    pub fn new(data: Vec<u8>) -> Result<Self> {
        Self::new_with_unity_version(data, None)
    }

    pub fn new_with_unity_version(data: Vec<u8>, unity_version_str: Option<&str>) -> Result<Self> {
        let mut stream = BinaryStream::new(data);
        stream.set_position(0);

        let sanity = stream.read_u32()?;
        if sanity != METADATA_MAGIC {
            return Err(Error::InvalidMetadata("Wrong magic number".into()));
        }

        let version_raw = stream.read_i32()?;
        if version_raw < 0 || version_raw > 200 {
            return Err(Error::InvalidMetadata("Invalid version".into()));
        }
        if version_raw < 16 {
            return Err(Error::UnsupportedVersion(version_raw));
        }
        let known_versions = [
            16, 17, 19, 20, 21, 22, 24, 27, 29, 31, 33, 35, 38, 39, 104, 105, 106,
        ];
        if !known_versions.contains(&version_raw) {
            eprintln!(
                "Warning: Unknown metadata version {version_raw}. Attempting anyway, results may be incorrect."
            );
        }
        if version_raw >= 38 {
            eprintln!(
                "Info: Unity 6 metadata (v{version_raw}) detected. Using variable-width index mode."
            );
        }

        let unity_version = unity_version_str.and_then(UnityVersion::parse);

        let version = if let Some(ref uv) = unity_version {
            let resolved = uv.resolve_sub_version(version_raw);
            if resolved != version_raw as f64 {
                eprintln!(
                    "Info: Unity {uv} detected. Resolved version {version_raw} -> {resolved}"
                );
            }
            resolved
        } else {
            version_raw as f64
        };

        stream.set_position(0);
        let header = Il2CppGlobalMetadataHeader::read(&mut stream, version)?;

        let mut meta = Self {
            stream,
            version,
            header,
            unity_version,
            image_defs: Vec::new(),
            assembly_defs: Vec::new(),
            type_defs: Vec::new(),
            method_defs: Vec::new(),
            parameter_defs: Vec::new(),
            field_defs: Vec::new(),
            property_defs: Vec::new(),
            event_defs: Vec::new(),
            generic_containers: Vec::new(),
            generic_parameters: Vec::new(),
            string_literals: Vec::new(),
            field_refs: Vec::new(),
            interface_indices: Vec::new(),
            interface_offsets: Vec::new(),
            nested_type_indices: Vec::new(),
            constraint_indices: Vec::new(),
            vtable_methods: Vec::new(),
            type_inline_arrays: Vec::new(),
            referenced_assemblies: Vec::new(),
            type_definition_sizes: Vec::new(),
            attribute_type_ranges: Vec::new(),
            attribute_types: Vec::new(),
            attribute_data_ranges: Vec::new(),
            metadata_usage_dic: HashMap::new(),
            metadata_usages_count: 0,
            field_default_values: HashMap::new(),
            param_default_values: HashMap::new(),
            attribute_type_ranges_dic: HashMap::new(),
            string_cache: HashMap::new(),
            rgctx_entries: Vec::new(),
            type_def_offset_to_index: HashMap::new(),
            generic_param_offset_to_index: HashMap::new(),
        };

        if meta.unity_version.is_none() {
            meta.detect_subversion()?;
        }
        let widths = IndexWidths::from_header(&meta.header, meta.version);
        set_index_widths(widths);
        meta.load_metadata()?;
        Ok(meta)
    }

    fn detect_subversion(&mut self) -> Result<()> {
        if self.version == 24.0 {
            if self.header.string_literal_offset == 264 {
                self.version = 24.2;
                self.stream.set_position(0);
                self.header = Il2CppGlobalMetadataHeader::read(&mut self.stream, self.version)?;
            } else {
                let images = self.read_metadata_array::<Il2CppImageDefinition>(
                    self.header.images_offset as u64,
                    self.header.images_size as u64,
                    None,
                )?;
                if images.iter().any(|img| img.token != 1) {
                    self.version = 24.1;
                }
            }

            if self.version != 24.0 {
                self.stream.set_position(0);
                self.header = Il2CppGlobalMetadataHeader::read(&mut self.stream, self.version)?;
            }
        }
        Ok(())
    }

    fn load_metadata(&mut self) -> Result<()> {
        let h = self.header.clone();
        let v38 = self.version >= 38.0;
        let _widths = IndexWidths::from_header(&h, self.version);

        macro_rules! load {
            ($t:ty, $off:expr, $size:expr, $count:expr) => {{
                let cnt = if v38 && $count > 0 {
                    Some($count as usize)
                } else {
                    None
                };
                self.read_metadata_array::<$t>($off as u64, $size as u64, cnt)?
            }};
        }

        self.image_defs = load!(Il2CppImageDefinition, h.images_offset, h.images_size, 0);

        if self.version == 24.2 {
            let assembly_element_size = 68u64;
            if h.assemblies_size as u64 / assembly_element_size < self.image_defs.len() as u64 {
                self.version = 24.4;
            }
        }

        self.assembly_defs = load!(
            Il2CppAssemblyDefinition,
            h.assemblies_offset,
            h.assemblies_size,
            0
        );

        if v38 {
            let (type_defs, td_offsets) = self
                .read_metadata_array_with_offsets::<Il2CppTypeDefinition>(
                    h.type_definitions_offset as u64,
                    h.type_definitions_size as u64,
                    if h.type_definitions_count > 0 {
                        Some(h.type_definitions_count as usize)
                    } else {
                        None
                    },
                )?;
            self.type_defs = type_defs;
            self.type_def_offset_to_index = td_offsets;
        } else {
            self.type_defs = load!(
                Il2CppTypeDefinition,
                h.type_definitions_offset,
                h.type_definitions_size,
                h.type_definitions_count
            );
        }

        self.method_defs = load!(
            Il2CppMethodDefinition,
            h.methods_offset,
            h.methods_size,
            h.methods_count
        );
        self.parameter_defs = load!(
            Il2CppParameterDefinition,
            h.parameters_offset,
            h.parameters_size,
            h.parameters_count
        );
        self.field_defs = load!(
            Il2CppFieldDefinition,
            h.fields_offset,
            h.fields_size,
            h.fields_count
        );

        let mut field_defaults_vec = load!(
            Il2CppFieldDefaultValue,
            h.field_default_values_offset,
            h.field_default_values_size,
            0
        );
        if self.version >= 104.0 && !field_defaults_vec.is_empty() {
            if let Some(last) = field_defaults_vec.last() {
                if last.field_index == -1 {
                    field_defaults_vec.pop();
                }
            }
        }
        self.field_default_values = field_defaults_vec
            .into_iter()
            .map(|v| (v.field_index, v))
            .collect();

        let param_defaults = load!(
            Il2CppParameterDefaultValue,
            h.parameter_default_values_offset,
            h.parameter_default_values_size,
            0
        );
        self.param_default_values = param_defaults
            .into_iter()
            .map(|v| (v.parameter_index, v))
            .collect();

        self.property_defs = load!(
            Il2CppPropertyDefinition,
            h.properties_offset,
            h.properties_size,
            h.properties_count
        );

        self.interface_indices = {
            let type_idx_sz = IndexWidths::get_type_index_size(&h);
            let count = h.interfaces_size as usize / type_idx_sz;
            let mut out = Vec::with_capacity(count);
            self.stream.set_position(h.interfaces_offset as u64);
            for _ in 0..count {
                out.push(self.stream.read_variable_index(type_idx_sz as u8)?);
            }
            out
        };

        self.interface_offsets = {
            let type_idx_sz = IndexWidths::get_type_index_size(&h);
            let each_sz = type_idx_sz + 4;
            let count = h.interface_offsets_size as usize / each_sz;
            let mut out = Vec::with_capacity(count);
            self.stream.set_position(h.interface_offsets_offset as u64);
            for _ in 0..count {
                out.push(Il2CppInterfaceOffset::read(&mut self.stream)?);
            }
            out
        };

        self.nested_type_indices = self.stream.read_i32_array(
            h.nested_types_offset as u64,
            h.nested_types_size as usize / 4,
        )?;

        self.event_defs = load!(
            Il2CppEventDefinition,
            h.events_offset,
            h.events_size,
            h.events_count
        );
        self.generic_containers = load!(
            Il2CppGenericContainer,
            h.generic_containers_offset,
            h.generic_containers_size,
            h.generic_containers_count
        );

        if v38 {
            let (generic_params, gp_offsets) = self
                .read_metadata_array_with_offsets::<Il2CppGenericParameter>(
                    h.generic_parameters_offset as u64,
                    h.generic_parameters_size as u64,
                    if h.generic_parameters_count > 0 {
                        Some(h.generic_parameters_count as usize)
                    } else {
                        None
                    },
                )?;
            self.generic_parameters = generic_params;
            self.generic_param_offset_to_index = gp_offsets;
        } else {
            self.generic_parameters = load!(
                Il2CppGenericParameter,
                h.generic_parameters_offset,
                h.generic_parameters_size,
                h.generic_parameters_count
            );
        }

        self.constraint_indices = self.stream.read_i32_array(
            h.generic_parameter_constraints_offset as u64,
            h.generic_parameter_constraints_size as usize / 4,
        )?;

        self.vtable_methods = self.stream.read_u32_array(
            h.vtable_methods_offset as u64,
            h.vtable_methods_size as usize / 4,
        )?;

        self.string_literals = load!(
            Il2CppStringLiteral,
            h.string_literal_offset,
            h.string_literal_size,
            0
        );

        if self.version > 16.0 {
            self.field_refs = load!(Il2CppFieldRef, h.field_refs_offset, h.field_refs_size, 0);

            if self.version < 27.0 {
                let usage_lists = load!(
                    Il2CppMetadataUsageList,
                    h.metadata_usage_lists_offset,
                    h.metadata_usage_lists_count,
                    0
                );
                let usage_pairs = load!(
                    Il2CppMetadataUsagePair,
                    h.metadata_usage_pairs_offset,
                    h.metadata_usage_pairs_count,
                    0
                );
                self.process_metadata_usage(&usage_lists, &usage_pairs);
            }
        }

        if self.version > 20.0 && self.version < 29.0 {
            self.attribute_type_ranges = load!(
                Il2CppCustomAttributeTypeRange,
                h.attributes_info_offset,
                h.attributes_info_count,
                0
            );
            self.attribute_types = self.stream.read_i32_array(
                h.attribute_types_offset as u64,
                h.attribute_types_count as usize / 4,
            )?;
        }

        if self.version >= 29.0 {
            self.attribute_data_ranges = load!(
                Il2CppCustomAttributeDataRange,
                h.attribute_data_range_offset,
                h.attribute_data_range_size,
                0
            );
        }

        if self.version > 24.0 {
            self.build_attribute_lookup();
        }

        self.metadata_usages_count = self.calculate_metadata_usages_count();

        if v38 {
            self.type_inline_arrays = if self.version >= 104.0 {
                load!(
                    Il2CppInlineArrayLength,
                    h.type_inline_arrays_offset,
                    h.type_inline_arrays_size,
                    h.type_inline_arrays_count
                )
            } else {
                Vec::new()
            };
        }

        if h.referenced_assemblies_offset > 0 && h.referenced_assemblies_size > 0 {
            self.referenced_assemblies = self.stream.read_i32_array(
                h.referenced_assemblies_offset as u64,
                h.referenced_assemblies_size as usize / 4,
            )?;
        }

        Ok(())
    }

    fn read_metadata_array<T: MetadataReadable>(
        &mut self,
        offset: u64,
        size: u64,
        count_override: Option<usize>,
    ) -> Result<Vec<T>> {
        if offset == 0 || size == 0 {
            return Ok(Vec::new());
        }
        let count = if let Some(c) = count_override {
            if c == 0 {
                return Ok(Vec::new());
            }
            c
        } else {
            let element_size = T::byte_size(self.version) as u64;
            if element_size == 0 {
                self.stream.set_position(offset);
                let first = T::read(&mut self.stream, self.version)?;
                let consumed = self.stream.position() - offset;
                if consumed == 0 {
                    return Ok(Vec::new());
                }
                let num_elements = (size / consumed) as usize;
                if num_elements == 0 {
                    return Ok(Vec::new());
                }
                let mut items = Vec::with_capacity(num_elements);
                items.push(first);
                for _ in 1..num_elements {
                    items.push(T::read(&mut self.stream, self.version)?);
                }
                return Ok(items);
            }
            (size / element_size) as usize
        };
        self.stream.set_position(offset);
        let mut items = Vec::with_capacity(count);
        for _ in 0..count {
            items.push(T::read(&mut self.stream, self.version)?);
        }
        Ok(items)
    }

    fn read_metadata_array_with_offsets<T: MetadataReadable>(
        &mut self,
        offset: u64,
        size: u64,
        count_override: Option<usize>,
    ) -> Result<(Vec<T>, HashMap<u64, usize>)> {
        if offset == 0 || size == 0 {
            return Ok((Vec::new(), HashMap::new()));
        }

        let count = if let Some(c) = count_override {
            if c == 0 {
                return Ok((Vec::new(), HashMap::new()));
            }
            c
        } else {
            let element_size = T::byte_size(self.version) as u64;
            if element_size == 0 {
                self.stream.set_position(offset);
                let before = self.stream.position();
                let first = T::read(&mut self.stream, self.version)?;
                let consumed = self.stream.position() - before;
                if consumed == 0 {
                    return Ok((Vec::new(), HashMap::new()));
                }
                let num_elements = (size / consumed) as usize;
                let mut items = Vec::with_capacity(num_elements);
                let mut offset_map = HashMap::with_capacity(num_elements);
                offset_map.insert(before - offset, 0);
                items.push(first);
                for i in 1..num_elements {
                    let pos_before = self.stream.position();
                    items.push(T::read(&mut self.stream, self.version)?);
                    offset_map.insert(pos_before - offset, i);
                }
                return Ok((items, offset_map));
            }
            (size / element_size) as usize
        };

        self.stream.set_position(offset);
        let mut items = Vec::with_capacity(count);
        let mut offset_map = HashMap::with_capacity(count);
        for i in 0..count {
            let pos_before = self.stream.position();
            items.push(T::read(&mut self.stream, self.version)?);
            offset_map.insert(pos_before - offset, i);
        }
        Ok((items, offset_map))
    }

    fn process_metadata_usage(
        &mut self,
        lists: &[Il2CppMetadataUsageList],
        pairs: &[Il2CppMetadataUsagePair],
    ) {
        for i in 1..=7u32 {
            self.metadata_usage_dic.insert(i, HashMap::new());
        }

        for list in lists {
            for i in 0..list.count as usize {
                let offset = list.start as usize + i;
                if offset >= pairs.len() {
                    continue;
                }
                let pair = &pairs[offset];
                let usage = (pair.encoded_source_index & 0xE0000000) >> 29;
                let decoded = if self.version >= 27.0 {
                    (pair.encoded_source_index & 0x1FFFFFFE) >> 1
                } else {
                    pair.encoded_source_index & 0x1FFFFFFF
                };

                if usage >= 1 && usage <= 7 {
                    if let Some(dic) = self.metadata_usage_dic.get_mut(&usage) {
                        dic.insert(pair.destination_index, decoded);
                    }
                }
            }
        }
    }

    fn calculate_metadata_usages_count(&self) -> usize {
        let mut max_index = 0u32;
        for dic in self.metadata_usage_dic.values() {
            if let Some(&m) = dic.keys().max() {
                if m > max_index {
                    max_index = m;
                }
            }
        }
        if max_index == 0 && self.metadata_usage_dic.values().all(|d| d.is_empty()) {
            0
        } else {
            max_index as usize + 1
        }
    }

    fn build_attribute_lookup(&mut self) {
        self.attribute_type_ranges_dic.clear();

        for (img_idx, image_def) in self.image_defs.iter().enumerate() {
            let mut dic = HashMap::new();
            let end = image_def.custom_attribute_start as usize
                + image_def.custom_attribute_count as usize;

            for i in image_def.custom_attribute_start as usize..end {
                if self.version >= 29.0 {
                    if let Some(range) = self.attribute_data_ranges.get(i) {
                        dic.insert(range.token, i);
                    }
                } else if let Some(range) = self.attribute_type_ranges.get(i) {
                    dic.insert(range.token, i);
                }
            }

            self.attribute_type_ranges_dic.insert(img_idx, dic);
        }
    }

    pub fn get_string_from_index(&mut self, index: i32) -> Result<String> {
        if let Some(cached) = self.string_cache.get(&index) {
            return Ok(cached.clone());
        }
        if index < 0 {
            return Err(crate::error::Error::Other(format!(
                "Negative string index {index}"
            )));
        }

        let string_base = self.header.string_offset as u64;
        let string_size = self.header.string_size as u64;
        let string_index = index as u64;
        if string_index >= string_size {
            return Err(crate::error::Error::Other(format!(
                "String index {} out of bounds (string blob size {})",
                index, self.header.string_size
            )));
        }

        let offset = string_base + string_index;
        let result = self.stream.read_string_to_null_at(offset)?;
        self.string_cache.insert(index, result.clone());
        Ok(result)
    }

    pub fn get_string_literal_from_index(&mut self, index: usize) -> Result<String> {
        if index >= self.string_literals.len() {
            return Err(crate::error::Error::Other(format!(
                "String literal index {} out of bounds (len {})",
                index,
                self.string_literals.len()
            )));
        }
        let sl = &self.string_literals[index];
        let data_base = self.header.string_literal_data_offset as u64;
        if self.version < 35.0 {
            self.stream.set_position(data_base + sl.data_index as u64);
            let bytes = self.stream.read_bytes(sl.length as usize)?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        } else {
            let data_end = self.header.string_literal_data_offset as u64
                + self.header.string_literal_data_size as u64;
            let next_offset = self
                .string_literals
                .get(index + 1)
                .map(|n| n.data_index as u64)
                .unwrap_or(data_end - data_base);
            let len = (next_offset - sl.data_index as u64) as usize;
            self.stream.set_position(data_base + sl.data_index as u64);
            let bytes = self.stream.read_bytes(len)?;
            Ok(String::from_utf8_lossy(&bytes).to_string())
        }
    }

    pub fn get_field_default_value(&self, field_index: i32) -> Option<&Il2CppFieldDefaultValue> {
        self.field_default_values.get(&field_index)
    }

    pub fn get_parameter_default_value(
        &self,
        param_index: i32,
    ) -> Option<&Il2CppParameterDefaultValue> {
        self.param_default_values.get(&param_index)
    }

    pub fn get_default_value_offset(&self, index: i32) -> u64 {
        self.header.field_and_parameter_default_value_data_offset as u64 + index as u64
    }

    pub fn get_custom_attribute_index(
        &self,
        image_index: usize,
        _custom_attribute_index: i32,
        token: u32,
    ) -> Option<usize> {
        if self.version > 24.0 {
            self.attribute_type_ranges_dic
                .get(&image_index)
                .and_then(|dic| dic.get(&token))
                .copied()
        } else if _custom_attribute_index >= 0 {
            Some(_custom_attribute_index as usize)
        } else {
            None
        }
    }
}

pub trait MetadataReadable: Sized {
    fn read(stream: &mut BinaryStream, version: f64) -> Result<Self>;
    fn byte_size(version: f64) -> usize;
}

macro_rules! impl_metadata_readable {
    ($t:ty) => {
        impl MetadataReadable for $t {
            fn read(stream: &mut BinaryStream, version: f64) -> Result<Self> {
                <$t>::read(stream, version)
            }
            fn byte_size(version: f64) -> usize {
                <$t>::byte_size(version)
            }
        }
    };
}

macro_rules! impl_metadata_readable_simple {
    ($t:ty, $size:expr) => {
        impl MetadataReadable for $t {
            fn read(stream: &mut BinaryStream, _version: f64) -> Result<Self> {
                <$t>::read(stream)
            }
            fn byte_size(_version: f64) -> usize {
                $size
            }
        }
    };
}

impl_metadata_readable!(Il2CppImageDefinition);
impl_metadata_readable!(Il2CppAssemblyDefinition);
impl_metadata_readable!(Il2CppTypeDefinition);
impl_metadata_readable!(Il2CppMethodDefinition);
impl_metadata_readable!(Il2CppParameterDefinition);
impl_metadata_readable!(Il2CppFieldDefinition);
impl_metadata_readable!(Il2CppFieldDefaultValue);
impl_metadata_readable!(Il2CppParameterDefaultValue);
impl_metadata_readable!(Il2CppPropertyDefinition);
impl_metadata_readable!(Il2CppEventDefinition);
impl_metadata_readable!(Il2CppGenericContainer);
impl_metadata_readable!(Il2CppGenericParameter);
impl_metadata_readable!(Il2CppStringLiteral);
impl_metadata_readable!(Il2CppFieldRef);
impl_metadata_readable!(Il2CppInlineArrayLength);
impl_metadata_readable_simple!(Il2CppMetadataUsageList, 8);
impl_metadata_readable_simple!(Il2CppMetadataUsagePair, 8);
impl_metadata_readable!(Il2CppCustomAttributeTypeRange);
impl_metadata_readable_simple!(Il2CppCustomAttributeDataRange, 8);
