/* Copyright 2013-present Barefoot Networks, Inc.
 * Copyright 2020 VMware, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Antonin Bas
 *
 */

#include <PI/frontends/cpp/tables.h>
#include <PI/frontends/proto/device_mgr.h>
#include <PI/pi.h>
#include <PI/proto/util.h>

#include <algorithm>
#include <cstdio>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>  // for std::pair
#include <vector>

#include "PI/proto/p4info_to_and_from_proto.h"  // for p4info_proto_reader
#include "access_arbitration.h"
#include "action_helpers.h"
#include "action_prof_mgr.h"
#include "common.h"
#include "digest_mgr.h"
#include "google/rpc/code.pb.h"
#include "idle_timeout_buffer.h"
#include "match_key_helpers.h"
#include "p4/tmp/p4config.pb.h"
#include "packet_io_mgr.h"
#include "pre_clone_mgr.h"
#include "pre_mc_mgr.h"
#include "report_error.h"
#include "server_config/server_config.h"
#include "status_macros.h"
#include "statusor.h"
#include "table_info_store.h"
#include "watch_port_enforcer.h"

namespace p4v1 = ::p4::v1;
namespace p4configv1 = ::p4::config::v1;
using p4configv1::P4Ids;

namespace pi {

namespace fe {

namespace proto {

using device_id_t = DeviceMgr::device_id_t;
using p4_id_t = common::p4_id_t;
using Status = DeviceMgr::Status;
using StreamMessageResponseCb = DeviceMgr::StreamMessageResponseCb;
using Code = ::google::rpc::Code;
using common::bytestring_p4rt_to_pi;
using common::bytestring_p4rt_to_pi_signed;
using common::bytestring_pi_to_p4rt;
using common::bytestring_pi_to_p4rt_signed;
using common::make_invalid_p4_id_status;
using common::SessionTemp;
using action_profile_set_map =
    std::unordered_map<pi_indirect_handle_t, p4v1::ActionProfileActionSet>;

// We don't yet have a mapping from PI error codes to ::google::rpc::Code
// values, so for now we almost always return UNKNOWN. It is likely that we will
// have our own error namespace (in addition to ::google::rpc::Code) anyway.

namespace {

// wraps the p4info pointer provided by the PI library into a unique_ptr
auto p4info_deleter = [](pi_p4info_t *p4info) { pi_destroy_config(p4info); };
using P4InfoWrapper = std::unique_ptr<pi_p4info_t, decltype(p4info_deleter)>;

// Builds the value of a register cell (a PI bytestring), starting from the most
// significant bit.
class CellWriter {
 public:
    explicit CellWriter(size_t bitwidth)
        : cell((bitwidth + 7) / 8, '\0'), bitwidth(bitwidth), pos(cell.size() * 8 - bitwidth) {}

    // appends a value of nbits bits, given as a PI bytestring
    void append(const std::string &value, size_t nbits) {
        if (nbits == bitwidth) {  // the value is the whole cell
            cell = value;
            pos += nbits;
            return;
        }
        size_t src = value.size() * 8 - nbits;
        for (size_t i = 0; i < nbits; i++, src++, pos++) {
            if (static_cast<uint8_t>(value[src / 8]) & (0x80u >> (src % 8)))
                cell[pos / 8] = static_cast<char>(cell[pos / 8] | (0x80u >> (pos % 8)));
        }
    }

    // appends nbits bits set to 0
    void append_zeros(size_t nbits) { pos += nbits; }

    const std::string &get() const { return cell; }

 private:
    std::string cell;
    size_t bitwidth;
    size_t pos;
};

// Reads the value of a register cell (a PI bytestring), starting from the most
// significant bit.
class CellReader {
 public:
    CellReader(const std::string &cell, size_t bitwidth)
        : cell(cell), bitwidth(bitwidth), pos(cell.size() * 8 - bitwidth) {}

    // returns the next nbits bits as a PI bytestring
    std::string read(size_t nbits) {
        if (nbits == bitwidth) {  // the value is the whole cell
            pos += nbits;
            return cell;
        }
        std::string value((nbits + 7) / 8, '\0');
        size_t dst = value.size() * 8 - nbits;
        for (size_t i = 0; i < nbits; i++, dst++, pos++) {
            if (static_cast<uint8_t>(cell[pos / 8]) & (0x80u >> (pos % 8))) {
                value[dst / 8] = static_cast<char>(value[dst / 8] | (0x80u >> (dst % 8)));
            }
        }
        return value;
    }

    void skip(size_t nbits) { pos += nbits; }

 private:
    const std::string &cell;
    size_t bitwidth;
    size_t pos;
};

// In PI, register cells are always bitstrings of the bitwidth stored in
// p4info. RegisterType describes how they are represented in P4Runtime
// (P4Data), which depends on the type of the cells in the P4 program, and
// converts the values between the two representations. The values of types
// other than bit<W> are laid out in the cells as described in pi_register.h.
class RegisterType {
 public:
    // Returns UNIMPLEMENTED if the cells of this type cannot be represented, e.g.
    // because of a @p4runtime_translation annotation. The error is not logged,
    // as the P4Info is still accepted.
    static StatusOr<RegisterType> make(const p4configv1::P4DataTypeSpec &type_spec,
                                       const p4configv1::P4TypeInfo &type_info) {
        RegisterType type;
        size_t nodes = 0;
        RETURN_IF_ERROR(type.init(type_spec, type_info, 0, &nodes));
        if (type.bitwidth == 0)
            return unsupported("Registers whose cells have 0 bits are not supported");
        return type;
    }

    template <typename... Args>
    static Status unsupported(const char *fmt, const Args &...args) {
        Status status;
        status.set_code(Code::UNIMPLEMENTED);
        status.set_message(fmt::format(fmt, args...));
        return status;
    }

    size_t get_bitwidth() const { return bitwidth; }

    StatusOr<std::string> p4rt_to_pi(const p4v1::P4Data &data) const {
        CellWriter writer(bitwidth);
        RETURN_IF_ERROR(write(data, &writer));
        return writer.get();
    }

    Status pi_to_p4rt(const std::string &cell, p4v1::P4Data *data) const {
        CellReader reader(cell, bitwidth);
        return read(&reader, data);
    }

 private:
    enum class Kind {
        BIT,  // bitstring
        INT,  // bitstring, in 2's complement
        BOOL,
        SERIALIZABLE_ENUM,  // enum_value (the value of the underlying type)
        ENUM,               // enum (the name of the member)
        ERROR,              // error (the name of the member)
        VARBIT,
        STRUCT,
        TUPLE,
        HEADER,
        HEADER_UNION,
        HEADER_STACK,
        HEADER_UNION_STACK,
    };

    // same limits as in p4info_to_and_from_proto.cpp
    static constexpr int kMaxDepth = 32;
    static constexpr size_t kMaxNodes = 1 << 16;
    static constexpr size_t kMaxBitwidth = std::numeric_limits<int32_t>::max();
    // for the index of enum and error members and the dynamic bitwidth of
    // varbits
    static constexpr size_t kIndexBitwidth = 32;

    static Status type_not_found(const char *what, const std::string &name) {
        return unsupported("{} '{}' is not defined in the P4Info type_info", what, name);
    }

    Status check_bitwidth() const {
        if (bitwidth > kMaxBitwidth) return unsupported("Register cells are too wide");
        RETURN_OK_STATUS();
    }

    Status set_bitwidth(int32_t w) {
        if (w < 0) return unsupported("Negative bitwidth in register type");
        bitwidth = static_cast<size_t>(w);
        RETURN_OK_STATUS();
    }

    Status add_member(RegisterType member) {
        bitwidth += member.bitwidth;  // both are at most kMaxBitwidth
        members.push_back(std::move(member));
        return check_bitwidth();
    }

    Status add_member(const p4configv1::P4DataTypeSpec &type_spec,
                      const p4configv1::P4TypeInfo &type_info, int depth, size_t *nodes) {
        RegisterType member;
        RETURN_IF_ERROR(member.init(type_spec, type_info, depth + 1, nodes));
        return add_member(std::move(member));
    }

    // nodes counts the types visited, as types can be reused many times
    Status init(const p4configv1::P4DataTypeSpec &type_spec,
                const p4configv1::P4TypeInfo &type_info, int depth, size_t *nodes) {
        if (depth > kMaxDepth) return unsupported("Register type is nested too deeply");
        if (++*nodes > kMaxNodes) return unsupported("Register type is too complex");
        switch (type_spec.type_spec_case()) {
            case p4configv1::P4DataTypeSpec::kBitstring:
                return init_bitstring(type_spec.bitstring());
            case p4configv1::P4DataTypeSpec::kBool:
                kind = Kind::BOOL;
                bitwidth = 1;
                RETURN_OK_STATUS();
            case p4configv1::P4DataTypeSpec::kTuple:
                kind = Kind::TUPLE;
                for (const auto &member : type_spec.tuple().members())
                    RETURN_IF_ERROR(add_member(member, type_info, depth, nodes));
                RETURN_OK_STATUS();
            case p4configv1::P4DataTypeSpec::kStruct: {
                const auto &name = type_spec.struct_().name();
                auto it = type_info.structs().find(name);
                if (it == type_info.structs().end()) return type_not_found("Struct", name);
                kind = Kind::STRUCT;
                for (const auto &member : it->second.members())
                    RETURN_IF_ERROR(add_member(member.type_spec(), type_info, depth, nodes));
                RETURN_OK_STATUS();
            }
            case p4configv1::P4DataTypeSpec::kHeader:
                return init_header(type_spec.header().name(), type_info);
            case p4configv1::P4DataTypeSpec::kHeaderUnion:
                return init_header_union(type_spec.header_union().name(), type_info);
            case p4configv1::P4DataTypeSpec::kHeaderStack: {
                const auto &stack = type_spec.header_stack();
                RegisterType header;
                RETURN_IF_ERROR(header.init_header(stack.header().name(), type_info));
                return init_stack(Kind::HEADER_STACK, std::move(header), stack.size());
            }
            case p4configv1::P4DataTypeSpec::kHeaderUnionStack: {
                const auto &stack = type_spec.header_union_stack();
                RegisterType header_union;
                RETURN_IF_ERROR(
                    header_union.init_header_union(stack.header_union().name(), type_info));
                return init_stack(Kind::HEADER_UNION_STACK, std::move(header_union), stack.size());
            }
            case p4configv1::P4DataTypeSpec::kEnum: {
                const auto &name = type_spec.enum_().name();
                auto it = type_info.enums().find(name);
                if (it == type_info.enums().end()) return type_not_found("Enum", name);
                if (it->second.members().empty())
                    return unsupported("Enum '{}' has no members", name);
                kind = Kind::ENUM;
                bitwidth = kIndexBitwidth;
                for (const auto &member : it->second.members()) names.push_back(member.name());
                RETURN_OK_STATUS();
            }
            case p4configv1::P4DataTypeSpec::kError: {
                const auto &members = type_info.error().members();
                if (members.empty())
                    return unsupported("The P4Info type_info does not define errors");
                kind = Kind::ERROR;
                bitwidth = kIndexBitwidth;
                names.assign(members.begin(), members.end());
                RETURN_OK_STATUS();
            }
            case p4configv1::P4DataTypeSpec::kSerializableEnum: {
                const auto &name = type_spec.serializable_enum().name();
                auto it = type_info.serializable_enums().find(name);
                if (it == type_info.serializable_enums().end())
                    return type_not_found("Serializable enum", name);
                kind = Kind::SERIALIZABLE_ENUM;
                return set_bitwidth(it->second.underlying_type().bitwidth());
            }
            case p4configv1::P4DataTypeSpec::kNewType: {
                const auto &name = type_spec.new_type().name();
                auto it = type_info.new_types().find(name);
                if (it == type_info.new_types().end()) return type_not_found("Type", name);
                if (!it->second.has_original_type()) {
                    return unsupported(
                        "Type '{}' has a @p4runtime_translation annotation, which is not "
                        "supported for registers",
                        name);
                }
                return init(it->second.original_type(), type_info, depth + 1, nodes);
            }
            default:
                return unsupported("Unknown register type");
        }
    }

    Status init_bitstring(const p4configv1::P4BitstringLikeTypeSpec &bitstring) {
        if (bitstring.has_bit()) {
            kind = Kind::BIT;
            return set_bitwidth(bitstring.bit().bitwidth());
        }
        if (bitstring.has_int_()) {
            kind = Kind::INT;
            return set_bitwidth(bitstring.int_().bitwidth());
        }
        if (bitstring.has_varbit()) {
            kind = Kind::VARBIT;
            RETURN_IF_ERROR(set_bitwidth(bitstring.varbit().max_bitwidth()));
            max_bitwidth = bitwidth;
            bitwidth += kIndexBitwidth;
            return check_bitwidth();
        }
        return unsupported("Unknown bitstring type");
    }

    Status init_header(const std::string &name, const p4configv1::P4TypeInfo &type_info) {
        auto it = type_info.headers().find(name);
        if (it == type_info.headers().end()) return type_not_found("Header", name);
        kind = Kind::HEADER;
        bitwidth = 1;  // validity bit
        for (const auto &member : it->second.members()) {
            if (member.type_spec().has_varbit()) {
                return unsupported(
                    "Header '{}' has a varbit field, whose bitwidth cannot be "
                    "represented in a P4Header",
                    name);
            }
            RegisterType field;
            RETURN_IF_ERROR(field.init_bitstring(member.type_spec()));
            RETURN_IF_ERROR(add_member(std::move(field)));
        }
        RETURN_OK_STATUS();
    }

    // the number of bits of the index of the valid header of a header union,
    // i.e. the smallest number of bits which can hold num_headers - 1
    static size_t union_index_bitwidth(size_t num_headers) {
        size_t bitwidth = 0;
        while ((size_t{1} << bitwidth) < num_headers) bitwidth++;
        return bitwidth;
    }

    Status init_header_union(const std::string &name, const p4configv1::P4TypeInfo &type_info) {
        auto it = type_info.header_unions().find(name);
        if (it == type_info.header_unions().end()) return type_not_found("Header union", name);
        kind = Kind::HEADER_UNION;
        // the index of the valid header, followed by the widest header
        size_t max_header_bitwidth = 0;
        for (const auto &member : it->second.members()) {
            RegisterType header;
            RETURN_IF_ERROR(header.init_header(member.header().name(), type_info));
            max_header_bitwidth = std::max(max_header_bitwidth, header.bitwidth);
            names.push_back(member.name());
            members.push_back(std::move(header));
        }
        index_bitwidth = union_index_bitwidth(members.size());
        bitwidth = index_bitwidth + max_header_bitwidth;
        return check_bitwidth();
    }

    Status init_stack(Kind stack_kind, RegisterType element, int32_t size) {
        if (size < 0) return unsupported("Negative size for header stack");
        kind = stack_kind;
        stack_size = static_cast<size_t>(size);
        if (element.bitwidth > 0 && stack_size > kMaxBitwidth / element.bitwidth)
            return unsupported("Register cells are too wide");
        bitwidth = element.bitwidth * stack_size;
        members.push_back(std::move(element));
        RETURN_OK_STATUS();
    }

    static Status wrong_data(const char *expected) {
        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Register data must be {}", expected);
    }

    static Status check_size(const char *what, int size, size_t expected_size) {
        if (static_cast<size_t>(size) != expected_size) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Expected {} {} in register data but got {}", expected_size, what,
                                size);
        }
        RETURN_OK_STATUS();
    }

    static std::string uint32_to_pi(uint32_t v) {
        std::string value(4, '\0');
        for (auto byte = value.rbegin(); byte != value.rend(); ++byte, v >>= 8)
            *byte = static_cast<char>(v & 0xff);
        return value;
    }

    static uint32_t pi_to_uint32(const std::string &value) {
        uint32_t v = 0;
        for (auto byte : value) v = (v << 8) | static_cast<uint8_t>(byte);
        return v;
    }

    // for BIT and INT
    StatusOr<std::string> bitstring_p4rt_to_pi(const std::string &str) const {
        if (kind == Kind::INT) return bytestring_p4rt_to_pi_signed(str, bitwidth);
        return bytestring_p4rt_to_pi(str, bitwidth);
    }

    std::string bitstring_pi_to_p4rt(const std::string &value) const {
        if (kind == Kind::INT) return bytestring_pi_to_p4rt_signed(value, bitwidth);
        return bytestring_pi_to_p4rt(value);
    }

    Status write(const p4v1::P4Data &data, CellWriter *writer) const {
        switch (kind) {
            case Kind::BIT:
            case Kind::INT: {
                if (data.data_case() != p4v1::P4Data::kBitstring) return wrong_data("a bitstring");
                ASSIGN_OR_RETURN(auto value, bitstring_p4rt_to_pi(data.bitstring()));
                writer->append(value, bitwidth);
                RETURN_OK_STATUS();
            }
            case Kind::BOOL:
                if (data.data_case() != p4v1::P4Data::kBool) return wrong_data("a bool");
                writer->append(std::string(1, data.bool_() ? '\x01' : '\x00'), 1);
                RETURN_OK_STATUS();
            case Kind::SERIALIZABLE_ENUM: {
                // any value of the underlying type is valid, even without a name
                if (data.data_case() != p4v1::P4Data::kEnumValue)
                    return wrong_data("an enum_value");
                ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(data.enum_value(), bitwidth));
                writer->append(value, bitwidth);
                RETURN_OK_STATUS();
            }
            case Kind::ENUM:
                if (data.data_case() != p4v1::P4Data::kEnum) return wrong_data("an enum");
                return write_index(data.enum_(), "the enum", writer);
            case Kind::ERROR:
                if (data.data_case() != p4v1::P4Data::kError) return wrong_data("an error");
                return write_index(data.error(), "error", writer);
            case Kind::VARBIT:
                if (data.data_case() != p4v1::P4Data::kVarbit) return wrong_data("a varbit");
                return write_varbit(data.varbit(), writer);
            case Kind::STRUCT:
                if (data.data_case() != p4v1::P4Data::kStruct) return wrong_data("a struct");
                return write_members(data.struct_(), writer);
            case Kind::TUPLE:
                if (data.data_case() != p4v1::P4Data::kTuple) return wrong_data("a tuple");
                return write_members(data.tuple(), writer);
            case Kind::HEADER:
                if (data.data_case() != p4v1::P4Data::kHeader) return wrong_data("a header");
                return write_header(data.header(), writer);
            case Kind::HEADER_UNION:
                if (data.data_case() != p4v1::P4Data::kHeaderUnion)
                    return wrong_data("a header_union");
                return write_header_union(data.header_union(), writer);
            case Kind::HEADER_STACK: {
                if (data.data_case() != p4v1::P4Data::kHeaderStack)
                    return wrong_data("a header_stack");
                const auto &entries = data.header_stack().entries();
                RETURN_IF_ERROR(check_size("entries", entries.size(), stack_size));
                for (const auto &entry : entries)
                    RETURN_IF_ERROR(members[0].write_header(entry, writer));
                RETURN_OK_STATUS();
            }
            case Kind::HEADER_UNION_STACK: {
                if (data.data_case() != p4v1::P4Data::kHeaderUnionStack)
                    return wrong_data("a header_union_stack");
                const auto &entries = data.header_union_stack().entries();
                RETURN_IF_ERROR(check_size("entries", entries.size(), stack_size));
                for (const auto &entry : entries)
                    RETURN_IF_ERROR(members[0].write_header_union(entry, writer));
                RETURN_OK_STATUS();
            }
        }
        RETURN_ERROR_STATUS(Code::INTERNAL, "Unknown register type");
    }

    Status write_index(const std::string &name, const char *what, CellWriter *writer) const {
        auto it = std::find(names.begin(), names.end(), name);
        if (it == names.end()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "'{}' is not a member of {}", name, what);
        }
        writer->append(uint32_to_pi(static_cast<uint32_t>(it - names.begin())), kIndexBitwidth);
        RETURN_OK_STATUS();
    }

    Status write_varbit(const p4v1::P4Varbit &varbit, CellWriter *writer) const {
        if (varbit.bitwidth() < 0 || static_cast<size_t>(varbit.bitwidth()) > max_bitwidth) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Varbit bitwidth must be between 0 and {}",
                                max_bitwidth);
        }
        // the value must fit in the dynamic bitwidth
        RETURN_IF_ERROR(bytestring_p4rt_to_pi(varbit.bitstring(), varbit.bitwidth()).status());
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(varbit.bitstring(), max_bitwidth));
        writer->append(uint32_to_pi(static_cast<uint32_t>(varbit.bitwidth())), kIndexBitwidth);
        writer->append(value, max_bitwidth);
        RETURN_OK_STATUS();
    }

    Status write_members(const p4v1::P4StructLike &struct_like, CellWriter *writer) const {
        RETURN_IF_ERROR(check_size("members", struct_like.members_size(), members.size()));
        for (size_t i = 0; i < members.size(); i++)
            RETURN_IF_ERROR(members[i].write(struct_like.members(i), writer));
        RETURN_OK_STATUS();
    }

    Status write_header(const p4v1::P4Header &header, CellWriter *writer) const {
        if (!header.is_valid()) {
            if (header.bitstrings_size() != 0) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "The bitstrings of an invalid header must be empty");
            }
            writer->append_zeros(bitwidth);
            RETURN_OK_STATUS();
        }
        RETURN_IF_ERROR(check_size("header fields", header.bitstrings_size(), members.size()));
        writer->append(std::string(1, '\x01'), 1);
        for (size_t i = 0; i < members.size(); i++) {
            ASSIGN_OR_RETURN(auto value, members[i].bitstring_p4rt_to_pi(header.bitstrings(i)));
            writer->append(value, members[i].bitwidth);
        }
        RETURN_OK_STATUS();
    }

    Status write_header_union(const p4v1::P4HeaderUnion &header_union, CellWriter *writer) const {
        const auto &name = header_union.valid_header_name();
        if (name.empty()) {
            if (header_union.has_valid_header()) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "valid_header must be unset when valid_header_name is empty");
            }
            writer->append_zeros(bitwidth);
            RETURN_OK_STATUS();
        }
        auto it = std::find(names.begin(), names.end(), name);
        if (it == names.end()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "'{}' is not a member of the header union",
                                name);
        }
        if (!header_union.valid_header().is_valid()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "valid_header must be a valid header");
        }
        auto index = static_cast<size_t>(it - names.begin());
        const auto &header = members[index];
        writer->append(uint32_to_pi(static_cast<uint32_t>(index)), index_bitwidth);
        RETURN_IF_ERROR(header.write_header(header_union.valid_header(), writer));
        writer->append_zeros(bitwidth - index_bitwidth - header.bitwidth);
        RETURN_OK_STATUS();
    }

    Status read(CellReader *reader, p4v1::P4Data *data) const {
        switch (kind) {
            case Kind::BIT:
            case Kind::INT:
                data->set_bitstring(bitstring_pi_to_p4rt(reader->read(bitwidth)));
                RETURN_OK_STATUS();
            case Kind::BOOL:
                data->set_bool_((reader->read(1)[0] & 1) != 0);
                RETURN_OK_STATUS();
            case Kind::SERIALIZABLE_ENUM:
                data->set_enum_value(bytestring_pi_to_p4rt(reader->read(bitwidth)));
                RETURN_OK_STATUS();
            case Kind::ENUM: {
                ASSIGN_OR_RETURN(auto name, read_index(reader, "enum"));
                data->set_enum_(name);
                RETURN_OK_STATUS();
            }
            case Kind::ERROR: {
                ASSIGN_OR_RETURN(auto name, read_index(reader, "error"));
                data->set_error(name);
                RETURN_OK_STATUS();
            }
            case Kind::VARBIT:
                return read_varbit(reader, data->mutable_varbit());
            case Kind::STRUCT:
                return read_members(reader, data->mutable_struct_());
            case Kind::TUPLE:
                return read_members(reader, data->mutable_tuple());
            case Kind::HEADER:
                read_header(reader, data->mutable_header());
                RETURN_OK_STATUS();
            case Kind::HEADER_UNION:
                return read_header_union(reader, data->mutable_header_union());
            case Kind::HEADER_STACK: {
                auto *header_stack = data->mutable_header_stack();
                for (size_t i = 0; i < stack_size; i++)
                    members[0].read_header(reader, header_stack->add_entries());
                RETURN_OK_STATUS();
            }
            case Kind::HEADER_UNION_STACK: {
                auto *header_union_stack = data->mutable_header_union_stack();
                for (size_t i = 0; i < stack_size; i++) {
                    RETURN_IF_ERROR(
                        members[0].read_header_union(reader, header_union_stack->add_entries()));
                }
                RETURN_OK_STATUS();
            }
        }
        RETURN_ERROR_STATUS(Code::INTERNAL, "Unknown register type");
    }

    StatusOr<std::string> read_index(CellReader *reader, const char *what) const {
        auto index = pi_to_uint32(reader->read(kIndexBitwidth));
        if (index >= names.size()) {
            RETURN_ERROR_STATUS(Code::INTERNAL, "Register cell does not hold a valid {} value",
                                what);
        }
        return names[index];
    }

    Status read_varbit(CellReader *reader, p4v1::P4Varbit *varbit) const {
        auto dynamic_bitwidth = pi_to_uint32(reader->read(kIndexBitwidth));
        auto value = bytestring_pi_to_p4rt(reader->read(max_bitwidth));
        if (dynamic_bitwidth > max_bitwidth ||
            !bytestring_p4rt_to_pi(value, dynamic_bitwidth).ok()) {
            RETURN_ERROR_STATUS(Code::INTERNAL, "Register cell does not hold a valid varbit value");
        }
        varbit->set_bitstring(value);
        varbit->set_bitwidth(static_cast<int32_t>(dynamic_bitwidth));
        RETURN_OK_STATUS();
    }

    Status read_members(CellReader *reader, p4v1::P4StructLike *struct_like) const {
        for (const auto &member : members)
            RETURN_IF_ERROR(member.read(reader, struct_like->add_members()));
        RETURN_OK_STATUS();
    }

    static bool read_validity_bit(CellReader *reader) { return (reader->read(1)[0] & 1) != 0; }

    // reads the fields of a valid header, after the validity bit
    void read_header_fields(CellReader *reader, p4v1::P4Header *header) const {
        header->set_is_valid(true);
        for (const auto &field : members) {
            header->add_bitstrings(field.bitstring_pi_to_p4rt(reader->read(field.bitwidth)));
        }
    }

    // the fields of an invalid header are not meaningful and are not returned
    void read_header(CellReader *reader, p4v1::P4Header *header) const {
        if (read_validity_bit(reader)) {
            read_header_fields(reader, header);
        } else {
            header->set_is_valid(false);
            reader->skip(bitwidth - 1);
        }
    }

    // all the headers start with the validity bit; if it is not set, no header
    // is valid and the index is not meaningful either
    Status read_header_union(CellReader *reader, p4v1::P4HeaderUnion *header_union) const {
        if (members.empty()) RETURN_OK_STATUS();  // no headers, so no bits
        auto index = pi_to_uint32(reader->read(index_bitwidth));
        if (!read_validity_bit(reader)) {
            reader->skip(bitwidth - index_bitwidth - 1);
            RETURN_OK_STATUS();
        }
        if (index >= members.size()) {
            RETURN_ERROR_STATUS(Code::INTERNAL,
                                "Register cell does not hold a valid header union value");
        }
        const auto &header = members[index];
        header.read_header_fields(reader, header_union->mutable_valid_header());
        header_union->set_valid_header_name(names[index]);
        reader->skip(bitwidth - index_bitwidth - header.bitwidth);
        RETURN_OK_STATUS();
    }

    Kind kind{Kind::BIT};
    // the bitwidth of the whole value
    size_t bitwidth{0};
    // for VARBIT, the maximum bitwidth of the value
    size_t max_bitwidth{0};
    // for HEADER_UNION, the bitwidth of the index of the valid header
    size_t index_bitwidth{0};
    // for ENUM and ERROR, the members in the order of the P4Info; for
    // HEADER_UNION, the names of the headers
    std::vector<std::string> names{};
    // for STRUCT and TUPLE, the members; for HEADER, the fields; for
    // HEADER_UNION, the headers; for HEADER_STACK and HEADER_UNION_STACK, the
    // type of the elements
    std::vector<RegisterType> members{};
    // for HEADER_STACK and HEADER_UNION_STACK
    size_t stack_size{0};
};

class P4ErrorReporter {
 public:
    void push_back(const p4v1::Error &error) {
        if (error.canonical_code() != Code::OK) errors.emplace_back(index, error);
        index++;
    }

    // TODO(antonin): remove this overload when we generalize the use of
    // p4v1::Error in the code?
    void push_back(const Status &status) {
        if (status.code() != Code::OK) {
            p4v1::Error error;
            error.set_canonical_code(status.code());
            error.set_message(status.message());
            error.set_space("ALL-sswitch-p4org");
            errors.emplace_back(index, error);
        }
        index++;
    }

    Status get_status() const {
        Status status;
        if (errors.empty()) {
            status.set_code(Code::OK);
        } else {
            p4v1::Error success;
            success.set_code(Code::OK);
            status.set_code(Code::UNKNOWN);
            size_t i = 0;
            for (const auto &p : errors) {
                for (; i++ < p.first;) {
                    auto success_any = status.add_details();
                    success_any->PackFrom(success);
                }
                auto error_any = status.add_details();
                error_any->PackFrom(p.second);
            }
            // add trailing OKs
            for (; i++ < index;) {
                auto success_any = status.add_details();
                success_any->PackFrom(success);
            }
        }
        return status;
    }

 private:
    std::vector<std::pair<size_t, p4v1::Error>> errors{};
    size_t index{0};
};

struct OneShotCleanup : public common::LocalCleanupIface {
    OneShotCleanup(ActionProfAccessOneshot *action_prof_access_oneshot,
                   pi_indirect_handle_t group_h)
        : action_prof_access_oneshot(action_prof_access_oneshot), group_h_to_delete(group_h) {}

    Status cleanup(const SessionTemp &session) override {
        if (!action_prof_access_oneshot) RETURN_OK_STATUS();
        auto status = action_prof_access_oneshot->group_delete(group_h_to_delete, session);
        if (IS_ERROR(status)) {
            RETURN_ERROR_STATUS(
                Code::INTERNAL,
                "Error encountered when cleaning up action profile group created "
                "by one-shot indirect table programming. This is a serious error and "
                "there is now a dangling action profile group. You may need to "
                "reboot the system");
        }
        RETURN_OK_STATUS();
    }

    void cancel() override { action_prof_access_oneshot = nullptr; }

    void update_group_h(pi_indirect_handle_t group_h) { group_h_to_delete = group_h; }

    ActionProfAccessOneshot *action_prof_access_oneshot;
    pi_indirect_handle_t group_h_to_delete;
};

// Saves the p4_device_config (target-specific) to a temporary file for later
// retrieval by GetForwardingPipelineConfig
struct ConfigFile {
 public:
    ConfigFile() {}

    ~ConfigFile() {
        if (fp != nullptr) std::fclose(fp);
    }

    Status change_config(const p4v1::ForwardingPipelineConfig &config_proto) {
        if (fp != nullptr) std::fclose(fp);  // delete old file
        fp = std::tmpfile();                 // new temporary file
        if (!fp) {
            RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot create temporary file to save config");
        }
        if (config_proto.p4_device_config().size() > 0) {
            auto nb_written = std::fwrite(config_proto.p4_device_config().data(),
                                          config_proto.p4_device_config().size(), 1, fp);
            if (nb_written != 1) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Error when saving config to temporary file");
            }
        }
        size = config_proto.p4_device_config().size();
        RETURN_OK_STATUS();
    }

    Status read_config(p4v1::ForwardingPipelineConfig *config_proto) {
        if (!fp || size == 0) RETURN_OK_STATUS();  // no config was saved
        if (std::fseek(fp, 0, SEEK_SET) != 0) {    // seek to start
            RETURN_ERROR_STATUS(Code::INTERNAL,
                                "Error when reading saved config from temporary file");
        }
        // Unfortunately, in C++11, one cannot write directly to the std::string
        // storage (unlike in C++17), so we need an extra copy. To avoid having 2
        // copies of the config simultaneously in memory, we read the file by chunks
        // of 512 bytes.
        char buffer[512];
        auto *device_config = config_proto->mutable_p4_device_config();
        device_config->reserve(size);
        size_t iters = size / sizeof(buffer);
        size_t remainder = size - iters * sizeof(buffer);
        size_t i;
        for (i = 0; i < iters && std::fread(buffer, sizeof(buffer), 1, fp); i++) {
            device_config->append(buffer, sizeof(buffer));
        }
        if (i != iters || (remainder != 0 && !std::fread(buffer, remainder, 1, fp))) {
            RETURN_ERROR_STATUS(Code::INTERNAL,
                                "Error when reading saved config from temporary file");
        }
        device_config->append(buffer, remainder);
        RETURN_OK_STATUS();
    }

 private:
    std::FILE *fp{nullptr};
    size_t size{0};
};

// RAII wrapper around pi_table_fetch_res_t to enable proper cleanup in case of
// failure.
struct PIEntries {
    explicit PIEntries(const SessionTemp &session) : session(session) {}

    ~PIEntries() {
        if (_init) pi_table_entries_fetch_done(session.get(), res);
    }

    Status fetch(pi_dev_tgt_t device_tgt, pi_p4_id_t table_id) {
        assert(!_init);
        auto pi_status = pi_table_entries_fetch(session.get(), device_tgt, table_id, &res);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading table entries from target");
        }
        _init = true;
        RETURN_OK_STATUS();
    }

    Status fetch_one(pi_dev_tgt_t device_tgt, pi_p4_id_t table_id, const pi::MatchKey &mk) {
        assert(!_init);
        auto pi_status =
            pi_table_entries_fetch_wkey(session.get(), device_tgt, table_id, mk.get(), &res);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading table entry from target");
        }
        _init = true;
        RETURN_OK_STATUS();
    }

    operator pi_table_fetch_res_t *() const { return res; }

    pi_table_fetch_res_t *operator->() const { return res; }

    bool _init{false};
    const SessionTemp &session;
    pi_table_fetch_res_t *res{nullptr};
};

// RAII wrapper around pi_act_prof_fetch_res_tt to enable proper cleanup in case
// of failure.
struct PIActProfEntries {
    explicit PIActProfEntries(const SessionTemp &session) : session(session) {}

    ~PIActProfEntries() {
        if (_init) pi_act_prof_entries_fetch_done(session.get(), res);
    }

    Status fetch(pi_dev_tgt_t device_tgt, pi_p4_id_t act_prof_id) {
        assert(!_init);
        auto pi_status = pi_act_prof_entries_fetch(session.get(), device_tgt, act_prof_id, &res);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN,
                                "Error when reading action profile entries from target");
        }
        _init = true;
        RETURN_OK_STATUS();
    }

    Status fetch_mbr(pi_dev_id_t dev_id, pi_p4_id_t act_prof_id, pi_indirect_handle_t mbr_handle) {
        assert(!_init);
        auto pi_status =
            pi_act_prof_mbr_fetch(session.get(), dev_id, act_prof_id, mbr_handle, &res);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN,
                                "Error when reading action profile member from target");
        }
        _init = true;
        RETURN_OK_STATUS();
    }

    Status fetch_grp(pi_dev_id_t dev_id, pi_p4_id_t act_prof_id, pi_indirect_handle_t grp_handle) {
        assert(!_init);
        auto pi_status =
            pi_act_prof_grp_fetch(session.get(), dev_id, act_prof_id, grp_handle, &res);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN,
                                "Error when reading action profile group from target");
        }
        _init = true;
        RETURN_OK_STATUS();
    }

    operator pi_act_prof_fetch_res_t *() const { return res; }

    pi_act_prof_fetch_res_t *operator->() const { return res; }

    bool _init{false};
    const SessionTemp &session;
    pi_act_prof_fetch_res_t *res{nullptr};
};

}  // namespace

class DeviceMgrImp {
 public:
    explicit DeviceMgrImp(device_id_t device_id)
        : device_id(device_id),
          device_tgt({static_cast<pi_dev_id_t>(device_id), 0xffff}),
          server_config(default_server_config),
          packet_io(device_id, &server_config),
          digest_mgr(device_id),
          idle_timeout_buffer(device_id),
          watch_port_enforcer(device_tgt, &access_arbitration) {}

    ~DeviceMgrImp() { pi_remove_device(device_id); }

    DeviceMgrImp(const DeviceMgrImp &) = delete;
    DeviceMgrImp &operator=(const DeviceMgrImp &) = delete;
    DeviceMgrImp(DeviceMgrImp &&) = delete;
    DeviceMgrImp &operator=(DeviceMgrImp &&) = delete;

    Status p4_change(const p4v1::ForwardingPipelineConfig &config_proto_new,
                     pi_p4info_t *p4info_new) {
        const auto &p4info_proto_new = config_proto_new.p4info();

        // the p4_change call will block until all pending notifications have been
        // processed; at this stage we assume no more notifications are received
        // from the target (since the pi_update_device_start call has returned)
        // until the pi_update_device_end call is made.
        idle_timeout_buffer.p4_change(p4info_new);

        SessionTemp session(false /* = batch */);

        table_info_store.reset();
        for (auto t_id = pi_p4info_table_begin(p4info_new); t_id != pi_p4info_table_end(p4info_new);
             t_id = pi_p4info_table_next(p4info_new, t_id)) {
            table_info_store.add_table(t_id);
            // Add the default entry to the table store. In P4_16 a table always has a
            // default entry and this code tries to treat default entries and regular
            // match entries as uniformly as possible. For example when the default
            // entry is set by the client for the first time using MODIFY, there
            // should already be an entry in the store.
            // We assume that the underlying target knows the default entry for each
            // table based on the target-specific blob sent to
            // _pi_update_device_start.
            pi::MatchKey match_key(p4info_new, t_id);
            match_key.set_is_default(true);
            pi_entry_handle_t default_entry_handle;
            auto pi_status = pi_table_default_action_get_handle(session.get(), device_tgt, t_id,
                                                                &default_entry_handle);
            if (pi_status != PI_STATUS_SUCCESS) {
                RETURN_ERROR_STATUS(Code::UNKNOWN,
                                    "Failed to query default entry handle from target for table {}",
                                    t_id);
            }
            // Note that idle timeout is not supported for default entries.
            table_info_store.add_entry(
                t_id, match_key,
                TableInfoStore::Data(default_entry_handle, 0 /* controller_metadata */,
                                     "" /* metadata */, 0 /* idle_timeout_ns */));

            // if idle timeout is supported, set min TTL
            if (pi_p4info_table_supports_idle_timeout(p4info_new, t_id)) {
                // we assume this is a reasonnable value for targets; concretely this
                // means that we don't expect the PI target to be able to support TTLs
                // under 500ms.
                constexpr uint64_t kIdleTimeoutMinTtlNs = 500 * 1000 * 1000;  // 500ms
                pi_idle_timeout_config_t config = {kIdleTimeoutMinTtlNs};
                auto pi_status =
                    pi_table_idle_timeout_config_set(session.get(), device_id, t_id, &config);
                if (pi_status != PI_STATUS_SUCCESS) {
                    // TODO(antonin): return error code?
                    Logger::get()->error("Failed to configure idle timeout on target");
                }
            }
        }

        watch_port_enforcer.p4_change(p4info_new);

        action_profs.clear();
        ASSIGN_OR_RETURN(auto pi_api_choice, ActionProfMgr::choose_pi_api(device_id));
        for (auto act_prof_id = pi_p4info_act_prof_begin(p4info_new);
             act_prof_id != pi_p4info_act_prof_end(p4info_new);
             act_prof_id = pi_p4info_act_prof_next(p4info_new, act_prof_id)) {
            std::unique_ptr<ActionProfMgr> mgr(new ActionProfMgr(
                device_tgt, act_prof_id, p4info_new, pi_api_choice, &watch_port_enforcer));
            action_profs.emplace(act_prof_id, std::move(mgr));
        }

        auto *pre_mc_mgr_ = new PreMcMgr(device_id);
        pre_clone_mgr.reset(new PreCloneMgr(device_tgt, pre_mc_mgr_));
        pre_mc_mgr.reset(pre_mc_mgr_);

        packet_io.p4_change(p4info_proto_new);

        digest_mgr.p4_change(p4info_proto_new);

        // we do this last, so that the ActProfMgr instances never point to an
        // invalid p4info, even though this is not strictly required here
        register_types = make_register_types(p4info_new, p4info_proto_new);
        p4info.reset(p4info_new);
        p4info_proto.CopyFrom(p4info_proto_new);
        config_cookie.CopyFrom(config_proto_new.cookie());
        RETURN_IF_ERROR(saved_device_config.change_config(config_proto_new));
        is_p4_config_set = true;
        if (config_proto_new.has_cookie()) {
            config_cookie.CopyFrom(config_proto_new.cookie());
            has_config_cookie = true;
        } else {
            has_config_cookie = false;
        }
        RETURN_OK_STATUS();
    }

    Status pipeline_config_set(p4v1::SetForwardingPipelineConfigRequest::Action action,
                               const p4v1::ForwardingPipelineConfig &config) {
        using SetConfigRequest = p4v1::SetForwardingPipelineConfigRequest;
        pi_status_t pi_status;
        if (action == SetConfigRequest::UNSPECIFIED) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid SetForwardingPipeline action");
        }

        pi_p4info_t *p4info_tmp = nullptr;
        if (action == SetConfigRequest::VERIFY || action == SetConfigRequest::VERIFY_AND_SAVE ||
            action == SetConfigRequest::VERIFY_AND_COMMIT ||
            action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            if (!pi::p4info::p4info_proto_reader(config.p4info(), &p4info_tmp))
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when importing p4info");
        }

        if (action == SetConfigRequest::VERIFY) RETURN_OK_STATUS();

        p4::tmp::P4DeviceConfig p4_device_config;
        const std::string *device_data = nullptr;
        bool uses_legacy_p4_device_config = false;
        if (p4_device_config.ParseFromString(config.p4_device_config())) {
            device_data = &p4_device_config.device_data();
            uses_legacy_p4_device_config = true;
            Logger::get()->warn("p4::tmp::P4DeviceConfig is deprecated");
        } else {
            device_data = &config.p4_device_config();
        }

        AccessArbitration::UpdateAccess update_access(&access_arbitration);

        // check that p4info => device assigned
        assert(!p4info || pi_is_device_assigned(device_id));

        auto remove_device = [this]() {
            pi_remove_device(device_id);
            table_info_store.reset();
            action_profs.clear();
            register_types.clear();
            p4info.reset(nullptr);
        };

        auto make_assign_options = [&p4_device_config]() {
            std::vector<pi_assign_extra_t> assign_options;
            for (const auto &p : p4_device_config.extras().kv()) {
                pi_assign_extra_t e;
                e.key = p.first.c_str();
                e.v = p.second.c_str();
                e.end_of_extras = 0;
                assign_options.push_back(e);
            }
            assign_options.push_back({1, NULL, NULL});
            return assign_options;
        };

        // This is for legacy support of bmv2
        if (action == SetConfigRequest::VERIFY_AND_COMMIT && uses_legacy_p4_device_config &&
            device_data->empty()) {
            if (pi_is_device_assigned(device_id)) remove_device();
            assert(!pi_is_device_assigned(device_id));
            auto assign_options = make_assign_options();
            pi_status = pi_assign_device(device_id, p4info_tmp, assign_options.data());
            if (pi_status != PI_STATUS_SUCCESS) {
                pi_destroy_config(p4info_tmp);
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when assigning device");
            }
            RETURN_IF_ERROR(p4_change(config, p4info_tmp));
            RETURN_OK_STATUS();
        }

        // assign device if needed, i.e. if device hasn't been assigned yet or if
        // the reassign flag is set
        if (action == SetConfigRequest::VERIFY_AND_SAVE ||
            action == SetConfigRequest::VERIFY_AND_COMMIT ||
            action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            if (uses_legacy_p4_device_config && pi_is_device_assigned(device_id) &&
                p4_device_config.reassign()) {
                remove_device();
            }
            if (!pi_is_device_assigned(device_id)) {
                auto assign_options = make_assign_options();
                pi_status = pi_assign_device(device_id, NULL, assign_options.data());
                if (pi_status != PI_STATUS_SUCCESS) {
                    pi_destroy_config(p4info_tmp);
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when trying to assign device");
                }
            }
        }

        // for reconcile, as per the P4Runtime spec, we need to preserve the
        // forwarding state if possible, which is why we do a read to store all
        // existing state.
        p4v1::ReadResponse forwarding_state;
        if (action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            auto status = save_forwarding_state(&forwarding_state);
            if (IS_ERROR(status)) {
                pi_destroy_config(p4info_tmp);
                return status;
            }
        }

        if (action == SetConfigRequest::VERIFY_AND_SAVE ||
            action == SetConfigRequest::VERIFY_AND_COMMIT ||
            action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            pi_status = pi_update_device_start(device_id, p4info_tmp, device_data->data(),
                                               device_data->size());
            if (pi_status != PI_STATUS_SUCCESS) {
                pi_destroy_config(p4info_tmp);
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error in first phase of device update");
            }
            RETURN_IF_ERROR(p4_change(config, p4info_tmp));
        }

        // for reconcile, replay the state saved before the pi_update_device_start
        // call (which itself wipes the state)
        if (action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            p4v1::WriteRequest write_request;
            for (auto &entity : *forwarding_state.mutable_entities()) {
                auto *update = write_request.add_updates();
                // counter, meter and register cells always exist, so they can only be
                // modified
                switch (entity.entity_case()) {
                    case p4v1::Entity::kCounterEntry:
                    case p4v1::Entity::kMeterEntry:
                    case p4v1::Entity::kRegisterEntry:
                        update->set_type(p4v1::Update::MODIFY);
                        break;
                    default:
                        update->set_type(p4v1::Update::INSERT);
                        break;
                }
                update->unsafe_arena_set_allocated_entity(&entity);
            }
            auto status = write_(write_request);
            for (auto &update : *write_request.mutable_updates())
                update.unsafe_arena_release_entity();
            if (IS_ERROR(status))
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reconciling config")
        }

        if (action == SetConfigRequest::VERIFY_AND_COMMIT || action == SetConfigRequest::COMMIT ||
            action == SetConfigRequest::RECONCILE_AND_COMMIT) {
            pi_status = pi_update_device_end(device_id);
            if (pi_status != PI_STATUS_SUCCESS) {
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error in second phase of device update");
            }
        }

        RETURN_OK_STATUS();
    }

    Status pipeline_config_get(p4v1::GetForwardingPipelineConfigRequest::ResponseType response_type,
                               p4v1::ForwardingPipelineConfig *config) {
        // if no config has been set, return an "empty" message
        if (!is_p4_config_set) RETURN_OK_STATUS();
        using GetConfigRequest = p4v1::GetForwardingPipelineConfigRequest;
        switch (response_type) {
            case GetConfigRequest::ALL:
                config->mutable_p4info()->CopyFrom(p4info_proto);
                RETURN_IF_ERROR(saved_device_config.read_config(config));
                break;
            case GetConfigRequest::COOKIE_ONLY:
                break;
            case GetConfigRequest::P4INFO_AND_COOKIE:
                config->mutable_p4info()->CopyFrom(p4info_proto);
                break;
            case GetConfigRequest::DEVICE_CONFIG_AND_COOKIE:
                RETURN_IF_ERROR(saved_device_config.read_config(config));
                break;
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "Invalid response_type in GetForwardingPipelineConfigRequest");
        }
        // always add cookie
        if (has_config_cookie) config->mutable_cookie()->CopyFrom(config_cookie);
        RETURN_OK_STATUS();
    }

    Status write(const p4v1::WriteRequest &request) {
        AccessArbitration::WriteAccess write_access(&access_arbitration, request, p4info.get());
        return write_(request);
    }

    Status read(const p4v1::ReadRequest &request, p4v1::ReadResponse *response) const {
        AccessArbitration::ReadAccess read_access(&access_arbitration);
        return read_(request, response);
    }

    Status read_one(const p4v1::Entity &entity, p4v1::ReadResponse *response) const {
        AccessArbitration::ReadAccess read_access(&access_arbitration);
        return read_one_(entity, response);
    }

    Status table_write(p4v1::Update::Type update, const p4v1::TableEntry &table_entry,
                       SessionTemp *session) {
        if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE)) return make_invalid_p4_id_status();

        if (table_entry.has_time_since_last_hit()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "has_time_since_last_hit must not be set in WriteRequest");
        }

        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                return table_insert(table_entry, session);
            case p4v1::Update::MODIFY:
                return table_modify(table_entry, session);
            case p4v1::Update::DELETE:
                return table_delete(table_entry, session);
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
                break;
        }
        RETURN_OK_STATUS();  // unreachable
    }

    Status meter_write(p4v1::Update::Type update, const p4v1::MeterEntry &meter_entry,
                       const SessionTemp &session) {
        if (!check_p4_id(meter_entry.meter_id(), P4Ids::METER)) return make_invalid_p4_id_status();
        if (!meter_entry.has_index()) {
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED,
                                "Wildcard write is not supported for indirect meters yet");
        }
        if (meter_entry.index().index() < 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "A negative number is not a valid index value");
        }
        auto index = static_cast<size_t>(meter_entry.index().index());
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "INSERT update type not supported for meters");
            case p4v1::Update::MODIFY: {
                pi_meter_spec_t pi_meter_spec;
                if (meter_entry.has_config()) {
                    RETURN_IF_ERROR(validate_meter_spec(meter_entry.config()));
                    pi_meter_spec =
                        meter_spec_proto_to_pi(meter_entry.config(), meter_entry.meter_id());
                } else {
                    pi_meter_spec = meter_spec_default(meter_entry.meter_id());
                }
                auto pi_status = pi_meter_set(session.get(), device_tgt, meter_entry.meter_id(),
                                              index, &pi_meter_spec);
                if (pi_status != PI_STATUS_SUCCESS)
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing meter spec");
            } break;
            case p4v1::Update::DELETE:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "DELETE update type not supported for meters");
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        RETURN_OK_STATUS();
    }

    Status entry_handle_from_table_entry(const p4v1::TableEntry &table_entry,
                                         pi_entry_handle_t *handle) const {
        pi::MatchKey match_key(p4info.get(), table_entry.table_id());
        RETURN_IF_ERROR(construct_match_key(table_entry, &match_key));
        auto entry_data = table_info_store.get_entry(table_entry.table_id(), match_key);
        if (entry_data == nullptr) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Cannot map table entry to handle");
        }
        *handle = entry_data->handle;
        RETURN_OK_STATUS();
    }

    Status direct_meter_write(p4v1::Update::Type update, const p4v1::DirectMeterEntry &meter_entry,
                              const SessionTemp &session) {
        if (!meter_entry.has_table_entry()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Missing table_entry field in DirectMeterEntry");
        }
        const auto &table_entry = meter_entry.table_entry();
        if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE)) return make_invalid_p4_id_status();

        // also works for default entry, since the default entry is added to the
        // table info store (with the corect target-generated handle) in p4_change
        pi_entry_handle_t entry_handle = 0;
        RETURN_IF_ERROR(entry_handle_from_table_entry(table_entry, &entry_handle));

        p4_id_t table_direct_meter_id =
            pi_get_table_direct_resource_p4_id(table_entry.table_id(), P4Ids::DIRECT_METER);
        if (table_direct_meter_id == PI_INVALID_ID) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct meters");
        }
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "INSERT update type not supported for meters");
            case p4v1::Update::MODIFY: {
                pi_meter_spec_t pi_meter_spec;
                if (meter_entry.has_config()) {
                    RETURN_IF_ERROR(validate_meter_spec(meter_entry.config()));
                    pi_meter_spec =
                        meter_spec_proto_to_pi(meter_entry.config(), table_direct_meter_id);
                } else {
                    pi_meter_spec = meter_spec_default(table_direct_meter_id);
                }
                auto pi_status = pi_meter_set_direct(
                    session.get(), device_tgt, table_direct_meter_id, entry_handle, &pi_meter_spec);
                if (pi_status != PI_STATUS_SUCCESS) {
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing direct meter spec");
                }
            } break;
            case p4v1::Update::DELETE:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "DELETE update type not supported for meters");
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        RETURN_OK_STATUS();
    }

    Status meter_read_one(p4_id_t meter_id, const p4v1::MeterEntry &meter_entry,
                          const SessionTemp &session, p4v1::ReadResponse *response) const {
        assert(pi_p4info_meter_get_direct(p4info.get(), meter_id) == PI_INVALID_ID);
        if (meter_entry.has_index()) {
            if (meter_entry.index().index() < 0) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "A negative number is not a valid index value");
            }
            auto entry = response->add_entities()->mutable_meter_entry();
            entry->CopyFrom(meter_entry);
            return meter_read_one_index(session, meter_id, entry);
        }
        // default index, read all
        auto meter_size = pi_p4info_meter_get_size(p4info.get(), meter_id);
        for (size_t index = 0; index < meter_size; index++) {
            auto entry = response->add_entities()->mutable_meter_entry();
            entry->set_meter_id(meter_id);
            auto index_msg = entry->mutable_index();
            index_msg->set_index(index);
            RETURN_IF_ERROR(meter_read_one_index(session, meter_id, entry));
        }
        RETURN_OK_STATUS();
    }

    Status meter_read(const p4v1::MeterEntry &meter_entry, const SessionTemp &session,
                      p4v1::ReadResponse *response) const {
        auto meter_id = meter_entry.meter_id();
        if (meter_id == 0) {  // read all entries for all meters
            for (auto m_id = pi_p4info_meter_begin(p4info.get());
                 m_id != pi_p4info_meter_end(p4info.get());
                 m_id = pi_p4info_meter_next(p4info.get(), m_id)) {
                if (pi_p4info_meter_get_direct(p4info.get(), m_id) != PI_INVALID_ID) continue;
                RETURN_IF_ERROR(meter_read_one(m_id, meter_entry, session, response));
            }
        } else {  // read for a single meter
            if (!check_p4_id(meter_id, P4Ids::METER)) return make_invalid_p4_id_status();
            if (pi_p4info_meter_get_direct(p4info.get(), meter_id) != PI_INVALID_ID) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "Cannot use MeterEntry with a direct meter");
            }
            RETURN_IF_ERROR(meter_read_one(meter_id, meter_entry, session, response));
        }
        RETURN_OK_STATUS();
    }

    Status direct_meter_read_one(const p4v1::TableEntry &table_entry, const SessionTemp &session,
                                 p4v1::ReadResponse *response) const {
        auto table_id = table_entry.table_id();
        p4_id_t table_direct_meter_id =
            pi_get_table_direct_resource_p4_id(table_id, P4Ids::DIRECT_METER);
        if (table_direct_meter_id == PI_INVALID_ID) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct meters");
        }

        // read single direct meter entry
        if (!table_entry.match().empty() || table_entry.is_default_action()) {
            // also works for default entry, since the default entry is added to the
            // table info store (with the corect target-generated handle) in p4_change
            pi_entry_handle_t entry_handle = 0;
            RETURN_IF_ERROR(entry_handle_from_table_entry(table_entry, &entry_handle));
            pi_meter_spec_t meter_spec;
            auto pi_status = pi_meter_read_direct(session.get(), device_tgt, table_direct_meter_id,
                                                  entry_handle, &meter_spec);
            if (pi_status != PI_STATUS_SUCCESS) {
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading meter from target");
            }
            auto entry = response->add_entities()->mutable_direct_meter_entry();
            entry->mutable_table_entry()->CopyFrom(table_entry);
            if (!meter_spec_is_default(meter_spec))
                meter_spec_pi_to_proto(meter_spec, entry->mutable_config());
            RETURN_OK_STATUS();
        }

        // read all direct meters in table; in order to do that we choose to read
        // all the table entries first, then extract direct meter values. As a
        // result, a lot of this code is duplicated from table_read_one.
        PIEntries entries(session);
        RETURN_IF_ERROR(entries.fetch(device_tgt, table_id));
        auto num_entries = pi_table_entries_num(entries);
        pi_table_ma_entry_t pi_entry;
        pi_entry_handle_t entry_handle;
        pi::MatchKey mk(p4info.get(), table_id);
        for (size_t i = 0; i < num_entries; i++) {
            pi_table_entries_next(entries, &pi_entry, &entry_handle);

            mk.from(pi_entry.match_key);

            auto *entry = response->add_entities()->mutable_direct_meter_entry();
            auto *tentry = entry->mutable_table_entry();
            tentry->set_table_id(table_id);
            RETURN_IF_ERROR(parse_match_key(p4info.get(), table_id, mk, tentry));

            // direct resources
            auto *direct_configs = pi_entry.entry.direct_res_config;
            if (!direct_configs) {
                RETURN_ERROR_STATUS(Code::INTERNAL,
                                    "Did not expect no direct resource for table entry");
            }
            bool meter_found = false;
            for (size_t j = 0; j < direct_configs->num_configs; j++) {
                const auto &config = direct_configs->configs[j];
                if (config.res_id != table_direct_meter_id) continue;
                meter_found = true;
                auto meter_spec = static_cast<pi_meter_spec_t *>(config.config);
                if (!meter_spec_is_default(*meter_spec)) {
                    meter_spec_pi_to_proto(*meter_spec, entry->mutable_config());
                }
                break;
            }
            if (!meter_found) {
                RETURN_ERROR_STATUS(Code::INTERNAL,
                                    "Did not expect no direct meter for table entry");
            }
        }
        RETURN_OK_STATUS();
    }

    Status direct_meter_read(const p4v1::DirectMeterEntry &meter_entry, const SessionTemp &session,
                             p4v1::ReadResponse *response) const {
        if (!meter_entry.has_table_entry()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Missing table_entry field in DirectMeterEntry");
        }
        const auto &table_entry = meter_entry.table_entry();
        if (table_entry.table_id() == 0) {
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED,
                                "Reading all direct meters for ALL tables is not supported yet");
        }
        if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE)) return make_invalid_p4_id_status();
        return direct_meter_read_one(table_entry, session, response);
    }

    Status parse_action_data(const pi_action_data_t *pi_action_data, p4v1::Action *action) const {
        ActionDataReader reader(pi_action_data);
        auto action_id = reader.get_action_id();
        action->set_action_id(action_id);
        size_t num_params;
        auto param_ids = pi_p4info_action_get_params(p4info.get(), action_id, &num_params);
        for (size_t j = 0; j < num_params; j++) {
            auto param = action->add_params();
            param->set_param_id(param_ids[j]);
            std::string value;
            reader.get_arg(param_ids[j], &value);
            param->set_value(bytestring_pi_to_p4rt(value));
        }
        RETURN_OK_STATUS();
    }

    Status parse_action_entry(
        p4_id_t table_id, const pi_table_entry_t *pi_entry, p4v1::TableEntry *entry,
        const action_profile_set_map &oneshot_map = action_profile_set_map({})) const {
        if (pi_entry->entry_type == PI_ACTION_ENTRY_TYPE_NONE) RETURN_OK_STATUS();

        auto table_action = entry->mutable_action();
        if (pi_entry->entry_type == PI_ACTION_ENTRY_TYPE_INDIRECT) {
            auto indirect_h = pi_entry->entry.indirect_handle;
            auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
            // check that table is indirect
            if (action_prof_id == PI_INVALID_ID) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "No implementation found for indirect table");
            }
            auto action_prof_mgr = get_action_prof_mgr(action_prof_id);
            switch (action_prof_mgr->get_selector_usage()) {
                case ActionProfMgr::SelectorUsage::UNSPECIFIED:
                    RETURN_ERROR_STATUS(Code::INTERNAL, "Invalid selector mode");
                case ActionProfMgr::SelectorUsage::ONESHOT: {
                    auto p_it = oneshot_map.find(indirect_h);
                    if (p_it == oneshot_map.end())
                        RETURN_ERROR_STATUS(Code::INTERNAL, "Invalid group handle");
                    table_action->mutable_action_profile_action_set()->CopyFrom(p_it->second);
                    RETURN_OK_STATUS();
                }
                case ActionProfMgr::SelectorUsage::MANUAL: {
                    auto access_manual = action_prof_mgr->manual().ValueOrDie();
                    ActionProfMemberId member_id;
                    if (access_manual->retrieve_member_id(indirect_h, &member_id)) {
                        table_action->set_action_profile_member_id(member_id);
                        RETURN_OK_STATUS();
                    }
                    ActionProfGroupId group_id;
                    if (!access_manual->retrieve_group_id(indirect_h, &group_id))
                        RETURN_ERROR_STATUS(Code::INTERNAL, "Invalid indirect handle");
                    table_action->set_action_profile_group_id(group_id);
                    RETURN_OK_STATUS();
                }
            }
        }

        return parse_action_data(pi_entry->entry.action_data, table_action->mutable_action());
    }

    // Map group handles to an ActionProfileActionSet message. This is required
    // for read-write symmetry when reading the contents of an action selector
    // programmed with the one-shot method. If the table is not indirect or the
    // selector does not use one-shot, nothing is added to the map.
    Status build_action_profile_action_set_map(p4_id_t table_id, action_profile_set_map *map,
                                               const SessionTemp &session) const {
        auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
        // check that table is indirect
        if (action_prof_id == PI_INVALID_ID) RETURN_OK_STATUS();
        auto action_prof_mgr = get_action_prof_mgr(action_prof_id);
        assert(action_prof_mgr);

        if (action_prof_mgr->get_selector_usage() != ActionProfMgr::SelectorUsage::ONESHOT) {
            RETURN_OK_STATUS();
        }

        auto access_oneshot = action_prof_mgr->oneshot().ValueOrDie();

        PIActProfEntries entries(session);
        RETURN_IF_ERROR(entries.fetch(device_tgt, action_prof_id));

        // first, build a map from member handle to action specification
        std::unordered_map<pi_indirect_handle_t, p4v1::Action> mbr_h_to_action;
        auto num_members = pi_act_prof_mbrs_num(entries);
        for (size_t i = 0; i < num_members; i++) {
            pi_action_data_t *action_data;
            pi_indirect_handle_t member_h;
            pi_act_prof_mbrs_next(entries, &action_data, &member_h);
            auto p = mbr_h_to_action.emplace(member_h, p4v1::Action());
            if (!p.second) RETURN_ERROR_STATUS(Code::INTERNAL, "Duplicate member handle");
            RETURN_IF_ERROR(parse_action_data(action_data, &p.first->second));
        }

        // then, iterate over groups and build the corresponding
        // ActionProfileActionSet using the action specifications included in
        // mbr_h_to_action,
        auto num_groups = pi_act_prof_grps_num(entries);
        for (size_t i = 0; i < num_groups; i++) {
            pi_indirect_handle_t *members_h;
            size_t num;
            pi_indirect_handle_t group_h;
            pi_act_prof_grps_next(entries, &members_h, &num, &group_h);
            auto p = map->emplace(group_h, p4v1::ActionProfileActionSet());
            if (!p.second) RETURN_ERROR_STATUS(Code::INTERNAL, "Duplicate group handle");
            // we cannot rely on the target returning the members in the correct order
            // (read-write symmetry), so we use the member list stored in
            // ActionProfMgr.
            std::vector<ActionProfAccessOneshot::OneShotMember> members_in_order;
            if (!access_oneshot->group_get_members(group_h, &members_in_order)) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Unknown group handle");
            }
            if (num != members_in_order.size())
                RETURN_ERROR_STATUS(Code::INTERNAL, "Mismatch in group size");
            auto *ap_action_set = &p.first->second;
            for (size_t j = 0; j < num; j++) {
                const auto &member = members_in_order[j];
                if (member.weight == 0) continue;
                auto *ap_action = ap_action_set->add_action_profile_actions();
                auto action_spec_it = mbr_h_to_action.find(member.member_h);
                if (action_spec_it == mbr_h_to_action.end())
                    RETURN_ERROR_STATUS(Code::INTERNAL, "Invalid member handle in group");
                ap_action->mutable_action()->CopyFrom(action_spec_it->second);
                ap_action->set_weight(member.weight);
                member.watch.to_p4rt(ap_action);
            }
        }

        RETURN_OK_STATUS();
    }

    // Query the remaining TTL value from the target and deduce the
    // "time_since_last_hit". This should be called when processing a ReadRequest
    // for a TableEntry where the "time_since_last_hit" message field is set, and
    // only if the P4 table actually supports entry ageing.
    Status set_time_since_last_hit(p4_id_t table_id, pi_entry_handle_t entry_handle,
                                   p4v1::TableEntry *table_entry, int64_t idle_timeout_ns,
                                   const SessionTemp &session) const {
        auto *time_since_last_hit = table_entry->mutable_time_since_last_hit();
        if (idle_timeout_ns == 0) {
            // TODO(antonin): This violates the spec, which states that we should
            // populate the correct value even for entries for which ageing is
            // disabled, but PI currently doesn't provide us with this information.
            time_since_last_hit->set_elapsed_ns(0);
        } else {
            uint64_t remaining_ttl_ns = 0;
            auto pi_status = pi_table_entry_get_remaining_ttl(session.get(), device_id, table_id,
                                                              entry_handle, &remaining_ttl_ns);
            if (pi_status != PI_STATUS_SUCCESS) {
                RETURN_ERROR_STATUS(Code::UNKNOWN,
                                    "Error when reading remaining entry TTL from target");
            }
            auto remaining_ttl_ns_ = static_cast<int64_t>(remaining_ttl_ns);
            time_since_last_hit->set_elapsed_ns(
                (idle_timeout_ns >= remaining_ttl_ns_) ? (idle_timeout_ns - remaining_ttl_ns_) : 0);
        }
        RETURN_OK_STATUS();
    }

    Status parse_direct_resources(const p4v1::TableEntry &requested_entry,
                                  const pi_direct_res_config_t *direct_configs,
                                  p4v1::TableEntry *entry) const {
        if (direct_configs != nullptr) {
            for (size_t j = 0; j < direct_configs->num_configs; j++) {
                const auto &config = direct_configs->configs[j];
                if (pi_is_direct_counter_id(config.res_id)) {
                    if (requested_entry.has_counter_data()) {
                        counter_data_pi_to_proto(*static_cast<pi_counter_data_t *>(config.config),
                                                 entry->mutable_counter_data());
                    }
                } else if (pi_is_direct_meter_id(config.res_id)) {
                    auto meter_spec = static_cast<pi_meter_spec_t *>(config.config);
                    if (requested_entry.has_meter_config() && !meter_spec_is_default(*meter_spec)) {
                        meter_spec_pi_to_proto(*meter_spec, entry->mutable_meter_config());
                    }
                } else {
                    RETURN_ERROR_STATUS(Code::INTERNAL, "Unknown direct resource type");
                }
            }
        }
        RETURN_OK_STATUS();
    }

    // useful to have requested_entry to perform checks
    Status table_read_default(p4_id_t table_id, const p4v1::TableEntry &requested_entry,
                              const SessionTemp &session, p4v1::ReadResponse *response) const {
        // RAII wrapper around pi_table_entry_t to enable proper cleanup in case of
        // failure.
        struct PIDefaultEntry {
            explicit PIDefaultEntry(const SessionTemp &session) : session(session) {}

            ~PIDefaultEntry() {
                if (_init) pi_table_default_action_done(session.get(), &entry);
            }

            Status get(pi_dev_tgt_t device_tgt, pi_p4_id_t table_id) {
                assert(!_init);
                auto pi_status =
                    pi_table_default_action_get(session.get(), device_tgt, table_id, &entry);
                if (pi_status != PI_STATUS_SUCCESS) {
                    RETURN_ERROR_STATUS(Code::UNKNOWN,
                                        "Error when reading default entry from target");
                }
                _init = true;
                RETURN_OK_STATUS();
            }

            operator const pi_table_entry_t *() const { return &entry; }

            const pi_table_entry_t *operator->() const { return &entry; }

            bool _init{false};
            const SessionTemp &session;
            pi_table_entry_t entry;
        };

        if (requested_entry.has_time_since_last_hit()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Default table entries do not support entry ageing, do not set "
                                "'time_since_last_hit' in your ReadRequest");
        }

        PIDefaultEntry entry(session);
        RETURN_IF_ERROR(entry.get(device_tgt, table_id));

        auto *table_entry = response->add_entities()->mutable_table_entry();
        table_entry->set_table_id(table_id);
        table_entry->set_is_default_action(true);
        RETURN_IF_ERROR(parse_action_entry(table_id, entry, table_entry));
        auto *direct_configs = entry->direct_res_config;
        RETURN_IF_ERROR(parse_direct_resources(requested_entry, direct_configs, table_entry));

        // TODO(antonin): it's a bit silly that we have to construct a MatchKey
        // object (which may imply a heap memory allocation) just to lookup the
        // controller metadata.
        pi::MatchKey mk(p4info.get(), table_id);
        mk.set_is_default(true);
        auto entry_data = table_info_store.get_entry(table_id, mk);
        // this would point to a serious bug since we add all the default entries to
        // the table info store ourselves in p4_change.
        if (entry_data == nullptr) {
            RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot find default entry in table info store");
        }
        table_entry->set_controller_metadata(entry_data->controller_metadata);
        table_entry->set_metadata(entry_data->metadata);

        RETURN_OK_STATUS();
    }

    Status table_read_one(p4_id_t table_id, const p4v1::TableEntry &requested_entry,
                          const SessionTemp &session, p4v1::ReadResponse *response) const {
        if (requested_entry.is_default_action()) {
            return table_read_default(table_id, requested_entry, session, response);
        }

        bool table_supports_idle_timeout =
            pi_p4info_table_supports_idle_timeout(p4info.get(), table_id);
        if (requested_entry.has_time_since_last_hit() && !table_supports_idle_timeout) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Do not set time_since_last_hit for a ReadRequest if the table "
                                "does not support idle timeout; yes, that includes wildcard reads");
        }

        // the map is needed if the table is indirect and was programmed using the
        // oneshot programming method, to guarantee read-write symmetry
        // TODO(antonin): optimize when single entry is read
        action_profile_set_map oneshot_map;
        RETURN_IF_ERROR(build_action_profile_action_set_map(table_id, &oneshot_map, session));

        pi::MatchKey expected_match_key(p4info.get(), table_id);
        PIEntries entries(session);
        if (requested_entry.match().empty()) {
            // we read all entries, PI doesn't provide any filtering capabilities
            // (you either read all entries or a single one)
            // TODO(antonin): implement filtering (action-based, priority-based) as
            // per the P4Runtime specification when iterating over entries below.
            RETURN_IF_ERROR(entries.fetch(device_tgt, table_id));
        } else {
            RETURN_IF_ERROR(construct_match_key(requested_entry, &expected_match_key));
            RETURN_IF_ERROR(entries.fetch_one(device_tgt, table_id, expected_match_key));
        }

        auto num_entries = pi_table_entries_num(entries);
        pi_table_ma_entry_t entry;
        pi_entry_handle_t entry_handle;
        pi::MatchKey mk(p4info.get(), table_id);
        for (size_t i = 0; i < num_entries; i++) {
            pi_table_entries_next(entries, &entry, &entry_handle);

            // TODO(antonin): what I really want to do here is a heterogeneous lookup
            // / comparison; instead I make a copy of the match key in the right
            // format and I use this for the lookup. If this is a performance issue,
            // we can find a better solution.
            mk.from(entry.match_key);

            auto *table_entry = response->add_entities()->mutable_table_entry();
            table_entry->set_table_id(table_id);
            RETURN_IF_ERROR(parse_match_key(p4info.get(), table_id, mk, table_entry));
            RETURN_IF_ERROR(parse_action_entry(table_id, &entry.entry, table_entry, oneshot_map));

            // direct resources
            auto *direct_configs = entry.entry.direct_res_config;
            RETURN_IF_ERROR(parse_direct_resources(requested_entry, direct_configs, table_entry));

            // If table is const (immutable P4 table), it is possible that the entries
            // were added out-of-band, i.e. without the P4Runtime service. In this
            // case, the entries would not be found in the table_info_store, and
            // anyway there would be no point in looking since there can be no
            // controller metadata for these immutable entries.
            bool table_is_const = pi_p4info_table_is_const(p4info.get(), table_id);
            if (table_is_const) continue;
            auto entry_data = table_info_store.get_entry(table_id, mk);
            // this would point to a serious bug in the implementation, and shoudn't
            // occur given that we keep the local state in sync with lower level state
            if (entry_data == nullptr) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Table state out-of-sync with target");
            }
            table_entry->set_controller_metadata(entry_data->controller_metadata);
            table_entry->set_metadata(entry_data->metadata);
            table_entry->set_idle_timeout_ns(entry_data->idle_timeout_ns);

            if (requested_entry.has_time_since_last_hit()) {
                RETURN_IF_ERROR(set_time_since_last_hit(table_id, entry_handle, table_entry,
                                                        entry_data->idle_timeout_ns, session));
            }

            // just a sanity check
            assert(entry_data->is_oneshot == (table_entry->action().type_case() ==
                                              p4v1::TableAction::kActionProfileActionSet));
        }

        RETURN_OK_STATUS();
    }

    // TODO(antonin): full filtering on the match key, action, ... as per the spec
    Status table_read(const p4v1::TableEntry &table_entry, const SessionTemp &session,
                      p4v1::ReadResponse *response) const {
        if (table_entry.table_id() == 0) {  // read all entries for all tables
            for (auto t_id = pi_p4info_table_begin(p4info.get());
                 t_id != pi_p4info_table_end(p4info.get());
                 t_id = pi_p4info_table_next(p4info.get(), t_id)) {
                RETURN_IF_ERROR(table_read_one(t_id, table_entry, session, response));
            }
        } else {  // read for a single table
            if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE))
                return make_invalid_p4_id_status();
            RETURN_IF_ERROR(table_read_one(table_entry.table_id(), table_entry, session, response));
        }
        RETURN_OK_STATUS();
    }

    Status action_profile_member_write(p4v1::Update::Type update,
                                       const p4v1::ActionProfileMember &member,
                                       const SessionTemp &session) {
        if (!check_p4_id(member.action_profile_id(), P4Ids::ACTION_PROFILE))
            return make_invalid_p4_id_status();
        auto action_prof_mgr = get_action_prof_mgr(member.action_profile_id());
        if (action_prof_mgr == nullptr) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Not a valid action profile id: {}",
                                member.action_profile_id());
        }
        ASSIGN_OR_RETURN(auto access_manual, action_prof_mgr->manual());
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                return access_manual->member_create(member, session);
            case p4v1::Update::MODIFY:
                return access_manual->member_modify(member, session);
            case p4v1::Update::DELETE:
                return access_manual->member_delete(member, session);
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        assert(0);
        RETURN_ERROR_STATUS(Code::INTERNAL);  // UNREACHABLE
    }

    Status action_profile_group_write(p4v1::Update::Type update,
                                      const p4v1::ActionProfileGroup &group,
                                      const SessionTemp &session) {
        if (!check_p4_id(group.action_profile_id(), P4Ids::ACTION_PROFILE))
            return make_invalid_p4_id_status();
        auto action_prof_mgr = get_action_prof_mgr(group.action_profile_id());
        if (action_prof_mgr == nullptr) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Not a valid action profile id: {}",
                                group.action_profile_id());
        }
        ASSIGN_OR_RETURN(auto access_manual, action_prof_mgr->manual());
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                return access_manual->group_create(group, session);
            case p4v1::Update::MODIFY:
                return access_manual->group_modify(group, session);
            case p4v1::Update::DELETE:
                return access_manual->group_delete(group, session);
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        assert(0);
        RETURN_ERROR_STATUS(Code::INTERNAL);  // UNREACHABLE
    }

    Status action_profile_member_read_one(p4_id_t action_profile_id,
                                          const p4v1::ActionProfileMember &member,
                                          const SessionTemp &session,
                                          p4v1::ReadResponse *response) const {
        auto action_prof_mgr = get_action_prof_mgr(action_profile_id);
        if (action_prof_mgr == nullptr) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Not a valid action profile id: {}",
                                action_profile_id);
        }
        ASSIGN_OR_RETURN(auto access_manual, action_prof_mgr->manual());

        PIActProfEntries entries(session);
        if (member.member_id() == 0) {
            RETURN_IF_ERROR(entries.fetch(device_tgt, action_profile_id));
        } else {
            pi_indirect_handle_t member_h;
            if (!access_manual->retrieve_member_handle(member.member_id(), &member_h)) {
                Logger::get()->warn(
                    "Member id {} does not match any known member in action profile {}",
                    member.member_id(), action_profile_id);
                RETURN_OK_STATUS();
            }
            RETURN_IF_ERROR(entries.fetch_mbr(device_tgt.dev_id, action_profile_id, member_h));
        }

        auto num_members = pi_act_prof_mbrs_num(entries);
        for (size_t i = 0; i < num_members; i++) {
            pi_action_data_t *action_data;
            pi_indirect_handle_t member_h;
            auto *member = response->add_entities()->mutable_action_profile_member();
            member->set_action_profile_id(action_profile_id);
            pi_act_prof_mbrs_next(entries, &action_data, &member_h);
            RETURN_IF_ERROR(parse_action_data(action_data, member->mutable_action()));
            ActionProfMemberId member_id;
            if (!access_manual->retrieve_member_id(member_h, &member_id)) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot map member handle to member id");
            }
            member->set_member_id(member_id);
        }

        RETURN_OK_STATUS();
    }

    Status action_profile_member_read(const p4v1::ActionProfileMember &member,
                                      const SessionTemp &session,
                                      p4v1::ReadResponse *response) const {
        if (member.action_profile_id() == 0) {
            for (auto act_prof_id = pi_p4info_act_prof_begin(p4info.get());
                 act_prof_id != pi_p4info_act_prof_end(p4info.get());
                 act_prof_id = pi_p4info_act_prof_next(p4info.get(), act_prof_id)) {
                RETURN_IF_ERROR(
                    action_profile_member_read_one(act_prof_id, member, session, response));
            }
        } else {
            if (!check_p4_id(member.action_profile_id(), P4Ids::ACTION_PROFILE))
                return make_invalid_p4_id_status();
            RETURN_IF_ERROR(action_profile_member_read_one(member.action_profile_id(), member,
                                                           session, response));
        }
        RETURN_OK_STATUS();
    }

    Status action_profile_group_read_one(p4_id_t action_profile_id,
                                         const p4v1::ActionProfileGroup &group,
                                         const SessionTemp &session,
                                         p4v1::ReadResponse *response) const {
        auto action_prof_mgr = get_action_prof_mgr(action_profile_id);
        if (action_prof_mgr == nullptr) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Not a valid action profile id: {}",
                                action_profile_id);
        }
        ASSIGN_OR_RETURN(auto access_manual, action_prof_mgr->manual());

        PIActProfEntries entries(session);
        if (group.group_id() == 0) {
            RETURN_IF_ERROR(entries.fetch(device_tgt, action_profile_id));
        } else {
            pi_indirect_handle_t group_h;
            if (!access_manual->retrieve_group_handle(group.group_id(), &group_h)) {
                Logger::get()->warn(
                    "Group id {} does not match any known group in action profile {}",
                    group.group_id(), action_profile_id);
                RETURN_OK_STATUS();
            }
            RETURN_IF_ERROR(entries.fetch_grp(device_tgt.dev_id, action_profile_id, group_h));
        }

        auto num_groups = pi_act_prof_grps_num(entries);
        for (size_t i = 0; i < num_groups; i++) {
            size_t num;
            pi_indirect_handle_t *members_h;
            pi_indirect_handle_t group_h;
            auto *group = response->add_entities()->mutable_action_profile_group();
            group->set_action_profile_id(action_profile_id);
            pi_act_prof_grps_next(entries, &members_h, &num, &group_h);
            ActionProfGroupId group_id;
            if (!access_manual->retrieve_group_id(group_h, &group_id)) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot map group handle to group id");
            }
            group->set_group_id(group_id);
            size_t max_size;
            if (!access_manual->group_get_max_size_user(group_id, &max_size)) {
                RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot retrieve max_size for group {}",
                                    group_id);
            }
            group->set_max_size(static_cast<int>(max_size));
            // TODO(antonin): while this is probably good to read from PI and validate
            // consistency, it is quite expensive compared to just using the state
            // stored in ActionProfMgr. Maybe we should consider doing that (or maybe
            // have a flag to choose one or the other).
            std::map<ActionProfMemberId, int> member_weights;
            int weight;
            WatchPort watch_port;
            for (size_t j = 0; j < num; j++) {
                ActionProfMemberId member_id;
                if (!access_manual->retrieve_member_id(members_h[j], &member_id)) {
                    RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot map member handle to member id");
                }
                if (!access_manual->get_member_info(group_id, member_id, &weight, &watch_port)) {
                    RETURN_ERROR_STATUS(Code::INTERNAL, "Cannot retrieve member info");
                }
                member_weights[member_id]++;
            }
            for (const auto &m : member_weights) {
                auto member = group->add_members();
                member->set_member_id(m.first);
                member->set_weight(m.second);
                watch_port.to_p4rt(member);
            }
        }

        RETURN_OK_STATUS();
    }

    Status action_profile_group_read(const p4v1::ActionProfileGroup &group,
                                     const SessionTemp &session,
                                     p4v1::ReadResponse *response) const {
        if (group.action_profile_id() == 0) {
            for (auto act_prof_id = pi_p4info_act_prof_begin(p4info.get());
                 act_prof_id != pi_p4info_act_prof_end(p4info.get());
                 act_prof_id = pi_p4info_act_prof_next(p4info.get(), act_prof_id)) {
                RETURN_IF_ERROR(
                    action_profile_group_read_one(act_prof_id, group, session, response));
            }
        } else {
            if (!check_p4_id(group.action_profile_id(), P4Ids::ACTION_PROFILE))
                return make_invalid_p4_id_status();
            RETURN_IF_ERROR(
                action_profile_group_read_one(group.action_profile_id(), group, session, response));
        }
        RETURN_OK_STATUS();
    }

    Status stream_message_request_handle(const p4v1::StreamMessageRequest &request) {
        p4v1::StreamError stream_error;
        auto status = stream_message_request_handle_(request, &stream_error);
        // a canonical_code of 0 can either mean no error or that stream
        // error-reporting was disabled.
        if (stream_error.canonical_code() == Code::OK || !cb_) return status;

        p4v1::StreamMessageResponse msg;
        msg.unsafe_arena_set_allocated_error(&stream_error);
        cb_(device_id, &msg, cookie_);
        msg.unsafe_arena_release_error();
        return status;
    }

    void stream_message_response_register_cb(StreamMessageResponseCb cb, void *cookie) {
        idle_timeout_register_cb(cb, cookie);
        packet_io.packet_in_register_cb(cb, cookie);
        digest_mgr.stream_message_response_register_cb(cb, cookie);
        cb_ = cb;
        cookie_ = cookie;
    }

    Status server_config_set(const p4::server::v1::Config &config) {
        server_config.set_config(config);
        RETURN_OK_STATUS();
    }

    Status server_config_get(p4::server::v1::Config *config) {
        config->CopyFrom(server_config.get_config());
        RETURN_OK_STATUS();
    }

    Status counter_write(p4v1::Update::Type update, const p4v1::CounterEntry &counter_entry,
                         const SessionTemp &session) {
        if (!check_p4_id(counter_entry.counter_id(), P4Ids::COUNTER))
            return make_invalid_p4_id_status();
        if (!counter_entry.has_index()) {
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED,
                                "Wildcard write is not supported for indirect counters yet");
        }
        if (counter_entry.index().index() < 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "A negative number is not a valid index value");
        }
        auto index = static_cast<size_t>(counter_entry.index().index());
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "INSERT update type not supported for counters");
            case p4v1::Update::MODIFY: {
                auto pi_counter_data =
                    counter_data_proto_to_pi(counter_entry.data(), counter_entry.counter_id());
                auto pi_status = pi_counter_write(
                    session.get(), device_tgt, counter_entry.counter_id(), index, &pi_counter_data);
                if (pi_status != PI_STATUS_SUCCESS)
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing to counter");
            } break;
            case p4v1::Update::DELETE:  // TODO(antonin): return error instead?
            {
                pi_counter_data_t pi_counter_data = {
                    PI_COUNTER_UNIT_PACKETS | PI_COUNTER_UNIT_BYTES, 0u, 0u};
                auto pi_status = pi_counter_write(
                    session.get(), device_tgt, counter_entry.counter_id(), index, &pi_counter_data);
                if (pi_status != PI_STATUS_SUCCESS)
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing to counter");
            } break;
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        RETURN_OK_STATUS();
    }

    Status direct_counter_write(p4v1::Update::Type update,
                                const p4v1::DirectCounterEntry &counter_entry,
                                const SessionTemp &session) {
        if (!counter_entry.has_table_entry()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Missing table_entry field in DirectCounterEntry");
        }
        const auto &table_entry = counter_entry.table_entry();
        if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE)) return make_invalid_p4_id_status();

        // also works for default entry, since the default entry is added to the
        // table info store (with the corect target-generated handle) in p4_change
        pi_entry_handle_t entry_handle = 0;
        RETURN_IF_ERROR(entry_handle_from_table_entry(table_entry, &entry_handle));

        p4_id_t table_direct_counter_id =
            pi_get_table_direct_resource_p4_id(table_entry.table_id(), P4Ids::DIRECT_COUNTER);
        if (table_direct_counter_id == PI_INVALID_ID) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct counters");
        }
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "INSERT update type not supported for counters");
            case p4v1::Update::MODIFY: {
                auto pi_counter_data =
                    counter_data_proto_to_pi(counter_entry.data(), table_direct_counter_id);
                auto pi_status =
                    pi_counter_write_direct(session.get(), device_tgt, table_direct_counter_id,
                                            entry_handle, &pi_counter_data);
                if (pi_status != PI_STATUS_SUCCESS) {
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing to direct counter");
                }
            } break;
            case p4v1::Update::DELETE:  // TODO(antonin): return error instead?
            {
                pi_counter_data_t pi_counter_data = {
                    PI_COUNTER_UNIT_PACKETS | PI_COUNTER_UNIT_BYTES, 0u, 0u};
                auto pi_status =
                    pi_counter_write_direct(session.get(), device_tgt, table_direct_counter_id,
                                            entry_handle, &pi_counter_data);
                if (pi_status != PI_STATUS_SUCCESS) {
                    RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when writing to direct counter");
                }
            } break;
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        RETURN_OK_STATUS();
    }

    Status counter_read_one(p4_id_t counter_id, const p4v1::CounterEntry &counter_entry,
                            const SessionTemp &session, p4v1::ReadResponse *response) const {
        assert(pi_p4info_counter_get_direct(p4info.get(), counter_id) == PI_INVALID_ID);
        if (counter_entry.has_index()) {
            if (counter_entry.index().index() < 0) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "A negative number is not a valid index value");
            }
            auto entry = response->add_entities()->mutable_counter_entry();
            entry->CopyFrom(counter_entry);
            return counter_read_one_index(session, counter_id, entry, true);
        }
        // default index, read all
        auto counter_size = pi_p4info_counter_get_size(p4info.get(), counter_id);
        {  // sync the entire counter array with HW
            auto pi_status = pi_counter_hw_sync(session.get(), device_tgt, counter_id, NULL, NULL);
            if (pi_status != PI_STATUS_SUCCESS)
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when doing HW counter sync");
        }
        for (size_t index = 0; index < counter_size; index++) {
            auto entry = response->add_entities()->mutable_counter_entry();
            entry->set_counter_id(counter_id);
            auto index_msg = entry->mutable_index();
            index_msg->set_index(index);
            RETURN_IF_ERROR(counter_read_one_index(session, counter_id, entry));
        }
        RETURN_OK_STATUS();
    }

    Status counter_read(const p4v1::CounterEntry &counter_entry, const SessionTemp &session,
                        p4v1::ReadResponse *response) const {
        auto counter_id = counter_entry.counter_id();
        if (counter_id == 0) {  // read all entries for all counters
            for (auto c_id = pi_p4info_counter_begin(p4info.get());
                 c_id != pi_p4info_counter_end(p4info.get());
                 c_id = pi_p4info_counter_next(p4info.get(), c_id)) {
                if (pi_p4info_counter_get_direct(p4info.get(), c_id) != PI_INVALID_ID) continue;
                RETURN_IF_ERROR(counter_read_one(c_id, counter_entry, session, response));
            }
        } else {  // read for a single counter
            if (!check_p4_id(counter_id, P4Ids::COUNTER)) return make_invalid_p4_id_status();
            if (pi_p4info_counter_get_direct(p4info.get(), counter_id) != PI_INVALID_ID) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "Cannot use CounterEntry with a direct counter");
            }
            RETURN_IF_ERROR(counter_read_one(counter_id, counter_entry, session, response));
        }
        RETURN_OK_STATUS();
    }

    Status direct_counter_read_one(const p4v1::TableEntry &table_entry, const SessionTemp &session,
                                   p4v1::ReadResponse *response) const {
        auto table_id = table_entry.table_id();
        p4_id_t table_direct_counter_id =
            pi_get_table_direct_resource_p4_id(table_id, P4Ids::DIRECT_COUNTER);
        if (table_direct_counter_id == PI_INVALID_ID) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct counters");
        }

        // read single direct counter entry
        if (!table_entry.match().empty() || table_entry.is_default_action()) {
            // also works for default entry, since the default entry is added to the
            // table info store (with the corect target-generated handle) in p4_change
            pi_entry_handle_t entry_handle = 0;
            RETURN_IF_ERROR(entry_handle_from_table_entry(table_entry, &entry_handle));
            pi_counter_data_t counter_data;
            auto pi_status =
                pi_counter_read_direct(session.get(), device_tgt, table_direct_counter_id,
                                       entry_handle, PI_COUNTER_FLAGS_HW_SYNC, &counter_data);
            if (pi_status != PI_STATUS_SUCCESS) {
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading counter from target");
            }
            auto entry = response->add_entities()->mutable_direct_counter_entry();
            entry->mutable_table_entry()->CopyFrom(table_entry);
            counter_data_pi_to_proto(counter_data, entry->mutable_data());
            RETURN_OK_STATUS();
        }

        // read all direct counters in table; in order to do that we choose to read
        // all the table entries first, then extract direct counter values. As a
        // result, a lot of this code is duplicated from table_read_one.
        PIEntries entries(session);
        RETURN_IF_ERROR(entries.fetch(device_tgt, table_id));
        auto num_entries = pi_table_entries_num(entries);
        pi_table_ma_entry_t pi_entry;
        pi_entry_handle_t entry_handle;
        pi::MatchKey mk(p4info.get(), table_id);
        for (size_t i = 0; i < num_entries; i++) {
            pi_table_entries_next(entries, &pi_entry, &entry_handle);

            mk.from(pi_entry.match_key);

            auto *entry = response->add_entities()->mutable_direct_counter_entry();
            auto *tentry = entry->mutable_table_entry();
            tentry->set_table_id(table_id);
            RETURN_IF_ERROR(parse_match_key(p4info.get(), table_id, mk, tentry));

            // direct resources
            auto *direct_configs = pi_entry.entry.direct_res_config;
            if (!direct_configs) {
                RETURN_ERROR_STATUS(Code::INTERNAL,
                                    "Did not expect no direct resource for table entry");
            }
            for (size_t j = 0; j < direct_configs->num_configs; j++) {
                const auto &config = direct_configs->configs[j];
                if (config.res_id != table_direct_counter_id) continue;
                counter_data_pi_to_proto(*static_cast<pi_counter_data_t *>(config.config),
                                         entry->mutable_data());
            }
            if (!entry->has_data()) {
                RETURN_ERROR_STATUS(Code::INTERNAL,
                                    "Did not expect no direct counter for table entry");
            }
        }
        RETURN_OK_STATUS();
    }

    Status direct_counter_read(const p4v1::DirectCounterEntry &counter_entry,
                               const SessionTemp &session, p4v1::ReadResponse *response) const {
        if (!counter_entry.has_table_entry()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Missing table_entry field in DirectCounterEntry");
        }
        const auto &table_entry = counter_entry.table_entry();
        if (table_entry.table_id() == 0) {
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED,
                                "Reading all direct counters for ALL tables is not supported yet");
        }
        if (!check_p4_id(table_entry.table_id(), P4Ids::TABLE)) return make_invalid_p4_id_status();
        return direct_counter_read_one(table_entry, session, response);
    }

    Status register_write(p4v1::Update::Type update, const p4v1::RegisterEntry &register_entry,
                          const SessionTemp &session) {
        auto register_id = register_entry.register_id();
        if (!check_p4_id(register_id, P4Ids::REGISTER)) return make_invalid_p4_id_status();
        // as for CounterEntry and MeterEntry, only MODIFY is allowed
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "INSERT update type not supported for registers");
            case p4v1::Update::MODIFY:
                break;
            case p4v1::Update::DELETE:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "DELETE update type not supported for registers");
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
        }
        ASSIGN_OR_RETURN(const auto *type, get_register_type(register_id));
        if (!register_entry.has_index()) {
            // wildcard write: the data is written to every cell, atomically with
            // respect to the data plane as required by the spec
            ASSIGN_OR_RETURN(auto value, type->p4rt_to_pi(register_entry.data()));
            auto pi_status =
                pi_register_write_all(session.get(), device_tgt, register_id, value.data());
            return register_status_pi_to_proto(pi_status, "Error when writing register to target");
        }
        auto size = pi_p4info_register_get_size(p4info.get(), register_id);
        RETURN_IF_ERROR(validate_register_index(register_entry.index(), size));
        ASSIGN_OR_RETURN(auto value, type->p4rt_to_pi(register_entry.data()));
        auto index = static_cast<size_t>(register_entry.index().index());
        return register_write_one_index(session, register_id, index, value);
    }

    Status register_read_one(p4_id_t register_id, const p4v1::RegisterEntry &register_entry,
                             const SessionTemp &session, p4v1::ReadResponse *response) const {
        ASSIGN_OR_RETURN(const auto *type, get_register_type(register_id));
        auto size = pi_p4info_register_get_size(p4info.get(), register_id);
        if (register_entry.has_index()) {
            RETURN_IF_ERROR(validate_register_index(register_entry.index(), size));
            auto entry = response->add_entities()->mutable_register_entry();
            entry->set_register_id(register_id);
            entry->mutable_index()->set_index(register_entry.index().index());
            return register_read_one_index(session, *type, entry);
        }
        // default index, read all
        for (size_t index = 0; index < size; index++) {
            auto entry = response->add_entities()->mutable_register_entry();
            entry->set_register_id(register_id);
            entry->mutable_index()->set_index(index);
            RETURN_IF_ERROR(register_read_one_index(session, *type, entry));
        }
        RETURN_OK_STATUS();
    }

    Status register_read(const p4v1::RegisterEntry &register_entry, const SessionTemp &session,
                         p4v1::ReadResponse *response) const {
        auto register_id = register_entry.register_id();
        if (register_id == 0) {  // read all registers
            // as for CounterEntry, the index (if set) selects the same cell in each
            // register; registers whose type cannot be represented are skipped, so
            // that a wildcard read of the whole forwarding state does not fail
            // because of them
            for (auto r_id = pi_p4info_register_begin(p4info.get());
                 r_id != pi_p4info_register_end(p4info.get());
                 r_id = pi_p4info_register_next(p4info.get(), r_id)) {
                auto it = register_types.find(r_id);
                if (it == register_types.end() || !it->second.ok()) continue;
                RETURN_IF_ERROR(register_read_one(r_id, register_entry, session, response));
            }
        } else {  // read for a single register
            if (!check_p4_id(register_id, P4Ids::REGISTER)) return make_invalid_p4_id_status();
            RETURN_IF_ERROR(register_read_one(register_id, register_entry, session, response));
        }
        RETURN_OK_STATUS();
    }

    Status pre_mc_write(p4v1::Update::Type update,
                        const p4v1::MulticastGroupEntry &mc_group_entry) {
        if (mc_group_entry.multicast_group_id() == 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "0 is not a valid group id");
        }
        if (mc_group_entry.multicast_group_id() >= PreMcMgr::first_reserved_group_id()) {
            RETURN_ERROR_STATUS(Code::OUT_OF_RANGE, "Group id value is too high");
        }
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                return pre_mc_mgr->group_create(mc_group_entry);
            case p4v1::Update::MODIFY:
                return pre_mc_mgr->group_modify(mc_group_entry);
            case p4v1::Update::DELETE:
                return pre_mc_mgr->group_delete(mc_group_entry);
            default:
                break;
        }
        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
    }

    Status pre_clone_write(p4v1::Update::Type update,
                           const p4v1::CloneSessionEntry &clone_session_entry,
                           const SessionTemp &session) {
        if (clone_session_entry.session_id() == 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "0 is not a valid session id");
        }
        switch (update) {
            case p4v1::Update::UNSPECIFIED:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Update type is not set");
            case p4v1::Update::INSERT:
                return pre_clone_mgr->session_create(clone_session_entry, session);
            case p4v1::Update::MODIFY:
                return pre_clone_mgr->session_modify(clone_session_entry, session);
            case p4v1::Update::DELETE:
                return pre_clone_mgr->session_delete(clone_session_entry, session);
            default:
                break;
        }
        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid update type");
    }

    Status pre_write(p4v1::Update::Type update, const p4v1::PacketReplicationEngineEntry &pre_entry,
                     const SessionTemp &session) {
        using PreEntry = p4v1::PacketReplicationEngineEntry;
        switch (pre_entry.type_case()) {
            case PreEntry::kMulticastGroupEntry:
                // PI uses a different session for multicast operations
                return pre_mc_write(update, pre_entry.multicast_group_entry());
            case PreEntry::kCloneSessionEntry:
                return pre_clone_write(update, pre_entry.clone_session_entry(), session);
            default:
                break;
        }
        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid PRE operation");
    }

    Status pre_mc_read(const p4v1::MulticastGroupEntry &mc_group_entry,
                       p4v1::ReadResponse *response) const {
        // This seems to be more appropriate than NOT_FOUND for this case.
        if (mc_group_entry.multicast_group_id() >= PreMcMgr::first_reserved_group_id()) {
            RETURN_ERROR_STATUS(Code::OUT_OF_RANGE, "Group id value is too high");
        }
        return pre_mc_mgr->group_read(mc_group_entry, response);
    }

    Status pre_clone_read(const p4v1::CloneSessionEntry &clone_session_entry,
                          const SessionTemp &session, p4v1::ReadResponse *response) const {
        return pre_clone_mgr->session_read(clone_session_entry, session, response);
    }

    Status pre_read(const p4v1::PacketReplicationEngineEntry &pre_entry, const SessionTemp &session,
                    p4v1::ReadResponse *response) const {
        using PreEntry = p4v1::PacketReplicationEngineEntry;
        switch (pre_entry.type_case()) {
            case PreEntry::kMulticastGroupEntry:
                // PI uses a different session for multicast operations
                return pre_mc_read(pre_entry.multicast_group_entry(), response);
            case PreEntry::kCloneSessionEntry:
                return pre_clone_read(pre_entry.clone_session_entry(), session, response);
            default:
                break;
        }
        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid PRE operation");
    }

    static void init(size_t max_devices) {
        auto pi_status = pi_init(max_devices, NULL);
        (void)pi_status;
        assert(pi_status == PI_STATUS_SUCCESS);
    }

    static Status init() {
        auto pi_status = pi_init(defaultMaxDevices, NULL);
        if (pi_status != PI_STATUS_SUCCESS)
            RETURN_ERROR_STATUS(Code::INTERNAL, "Error when initializing PI library");
        RETURN_OK_STATUS()
    }

    static Status init(const p4::server::v1::Config &config) {
        auto pi_status = pi_init(defaultMaxDevices, NULL);
        if (pi_status != PI_STATUS_SUCCESS)
            RETURN_ERROR_STATUS(Code::INTERNAL, "Error when initializing PI library");
        default_server_config = config;
        RETURN_OK_STATUS()
    }

    static Status init(const std::string &config_text, const std::string &version) {
        auto pi_status = pi_init(defaultMaxDevices, NULL);
        if (pi_status != PI_STATUS_SUCCESS)
            RETURN_ERROR_STATUS(Code::INTERNAL, "Error when initializing PI library");
        if (version != "v1") {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Server config version {} not supported",
                                version);
        }
        if (!ServerConfigFromText<p4::server::v1::Config>::parse(config_text,
                                                                 &default_server_config)) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid text format for server config");
        }
        RETURN_OK_STATUS();
    }

    static void destroy() { pi_destroy(); }

 private:
    // This is no longer required by PI and it no longer needs to be provided when
    // calling DeviceMgr::init. For backwards-compatibility we still have to
    // provide a dummy value to pi_init.
    static constexpr size_t defaultMaxDevices = 256;

    // internal version of read, which does not request read access from
    // access_arbitration
    Status read_(const p4v1::ReadRequest &request, p4v1::ReadResponse *response) const {
        Status status;
        status.set_code(Code::OK);
        for (const auto &entity : request.entities()) {
            status = read_one_(entity, response);
            if (status.code() != Code::OK) break;
        }
        return status;
    }

    // internal version of read, which does not request read access from
    // access_arbitration
    Status read_one_(const p4v1::Entity &entity, p4v1::ReadResponse *response) const {
        SessionTemp session(false /* = batch */);
        switch (entity.entity_case()) {
            case p4v1::Entity::kTableEntry:
                return table_read(entity.table_entry(), session, response);
            case p4v1::Entity::kActionProfileMember:
                return action_profile_member_read(entity.action_profile_member(), session,
                                                  response);
            case p4v1::Entity::kActionProfileGroup:
                return action_profile_group_read(entity.action_profile_group(), session, response);
            case p4v1::Entity::kMeterEntry:
                return meter_read(entity.meter_entry(), session, response);
            case p4v1::Entity::kDirectMeterEntry:
                return direct_meter_read(entity.direct_meter_entry(), session, response);
            case p4v1::Entity::kCounterEntry:
                return counter_read(entity.counter_entry(), session, response);
            case p4v1::Entity::kDirectCounterEntry:
                return direct_counter_read(entity.direct_counter_entry(), session, response);
            case p4v1::Entity::kPacketReplicationEngineEntry:
                return pre_read(entity.packet_replication_engine_entry(), session, response);
            case p4v1::Entity::kValueSetEntry:  // TODO(antonin)
                RETURN_ERROR_STATUS(Code::UNIMPLEMENTED, "ValueSet reads are not supported yet");
            case p4v1::Entity::kRegisterEntry:
                return register_read(entity.register_entry(), session, response);
            case p4v1::Entity::kDigestEntry:
                return digest_mgr.config_read(entity.digest_entry(), response);
            default:
                RETURN_ERROR_STATUS(Code::UNKNOWN, "Incorrect entity type");
        }
        RETURN_OK_STATUS();  // unreachable
    }

    // internal version of write, which does not request write access from
    // access_arbitration
    Status write_(const p4v1::WriteRequest &request) {
        if (request.atomicity() != p4v1::WriteRequest::CONTINUE_ON_ERROR) {
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED,
                                "Support for atomic write modes has not been implemented yet");
        }
        Status status;
        status.set_code(Code::OK);
        SessionTemp session(true /* = batch */);
        P4ErrorReporter error_reporter;
        for (const auto &update : request.updates()) {
            const auto &entity = update.entity();
            switch (entity.entity_case()) {
                case p4v1::Entity::kExternEntry:
                    Logger::get()->error("No extern support yet");
                    status.set_code(Code::UNIMPLEMENTED);
                    break;
                case p4v1::Entity::kTableEntry:
                    status = table_write(update.type(), entity.table_entry(), &session);
                    break;
                case p4v1::Entity::kActionProfileMember:
                    status = action_profile_member_write(update.type(),
                                                         entity.action_profile_member(), session);
                    break;
                case p4v1::Entity::kActionProfileGroup:
                    status = action_profile_group_write(update.type(),
                                                        entity.action_profile_group(), session);
                    break;
                case p4v1::Entity::kMeterEntry:
                    status = meter_write(update.type(), entity.meter_entry(), session);
                    break;
                case p4v1::Entity::kDirectMeterEntry:
                    status =
                        direct_meter_write(update.type(), entity.direct_meter_entry(), session);
                    break;
                case p4v1::Entity::kCounterEntry:
                    status = counter_write(update.type(), entity.counter_entry(), session);
                    break;
                case p4v1::Entity::kDirectCounterEntry:
                    status =
                        direct_counter_write(update.type(), entity.direct_counter_entry(), session);
                    break;
                case p4v1::Entity::kPacketReplicationEngineEntry:
                    status =
                        pre_write(update.type(), entity.packet_replication_engine_entry(), session);
                    break;
                case p4v1::Entity::kValueSetEntry:  // TODO(antonin)
                    status =
                        ERROR_STATUS(Code::UNIMPLEMENTED, "ValueSet writes are not supported yet");
                    break;
                case p4v1::Entity::kRegisterEntry:
                    status = register_write(update.type(), entity.register_entry(), session);
                    break;
                case p4v1::Entity::kDigestEntry:
                    status = digest_mgr.config_write(entity.digest_entry(), update.type(), session);
                    break;
                default:
                    status = ERROR_STATUS(Code::UNKNOWN, "Incorrect entity type");
                    break;
            }
            auto cleanup_status = session.local_cleanup();
            error_reporter.push_back(IS_OK(cleanup_status) ? status : cleanup_status);
        }
        return error_reporter.get_status();
    }

    Status stream_message_request_handle_(const p4v1::StreamMessageRequest &request,
                                          p4v1::StreamError *stream_error) {
        switch (request.update_case()) {
            case p4v1::StreamMessageRequest::kArbitration:
                // must be handled by server code
                RETURN_ERROR_STATUS(Code::INTERNAL,
                                    "Arbitration mesages must be handled by server");
            case p4v1::StreamMessageRequest::kPacket:
                return packet_io.packet_out_send(request.packet(), stream_error);
            case p4v1::StreamMessageRequest::kDigestAck:
                digest_mgr.ack(request.digest_ack());
                RETURN_OK_STATUS();
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid stream message request type");
        }
        assert(0);
        RETURN_ERROR_STATUS(Code::INTERNAL);  // unreachable
    }

    p4_id_t pi_get_table_direct_resource_p4_id(pi_p4_id_t table_id,
                                               P4Ids::Prefix resource_type) const {
        size_t num_direct_resources = 0;
        p4_id_t table_direct_resource_id = PI_INVALID_ID;
        const pi_p4_id_t *direct_resource =
            pi_p4info_table_get_direct_resources(p4info.get(), table_id, &num_direct_resources);
        for (size_t i = 0; i < num_direct_resources; i++) {
            if (check_p4_id(direct_resource[i], resource_type)) {
                table_direct_resource_id = direct_resource[i];
                break;
            }
        }
        return table_direct_resource_id;
    }

    bool check_p4_id(p4_id_t p4_id, P4Ids::Prefix expected_type) const {
        return (pi::proto::util::resource_type_from_id(p4_id) == expected_type) &&
               pi_p4info_is_valid_id(p4info.get(), p4_id);
    }

    const p4v1::FieldMatch *find_mf(const p4v1::TableEntry &entry, pi_p4_id_t mf_id) const {
        for (const auto &mf : entry.match())
            if (mf.field_id() == mf_id) return &mf;
        return nullptr;
    }

    Status set_valid_match(pi::MatchKey *match_key, pi_p4_id_t mf_id,
                           const p4v1::FieldMatch::Exact &mf, size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(mf.value(), bitwidth));
        // For backward-compatibility with old workflow. A P4_14 valid match type is
        // replaced by an exact match in the P4Info, which is why we read the value
        // from the exact field in the P4Runtime message ('\x00' means invalid and
        // every other value means valid).
        match_key->set_valid(mf_id, value != std::string("\x00", 1));
        RETURN_OK_STATUS();
    }

    Status set_exact_match(pi::MatchKey *match_key, pi_p4_id_t mf_id,
                           const p4v1::FieldMatch::Exact &mf, size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(mf.value(), bitwidth));
        match_key->set_exact(mf_id, value.data(), value.size());
        RETURN_OK_STATUS();
    }

    Status set_lpm_match(pi::MatchKey *match_key, pi_p4_id_t mf_id, const p4v1::FieldMatch::LPM &mf,
                         size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(mf.value(), bitwidth));
        const auto pLen = mf.prefix_len();
        if (pLen < 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Prefix length cannot be < 0");
        }
        if (static_cast<size_t>(pLen) > bitwidth) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Prefix length cannot be > bitwidth");
        }
        if (pLen == 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Invalid reprsentation of 'don't care' LPM match, "
                                "omit match field instead of using a prefix length of 0");
        }
        // makes sure that value ends with zeros
        if (!common::check_prefix_trailing_zeros(value, pLen)) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Invalid LPM value, incorrect number of trailing zeros");
        }
        match_key->set_lpm(mf_id, value.data(), value.size(), pLen);
        RETURN_OK_STATUS();
    }

    Status set_ternary_match(pi::MatchKey *match_key, pi_p4_id_t mf_id,
                             const p4v1::FieldMatch::Ternary &mf, size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(mf.value(), bitwidth));
        ASSIGN_OR_RETURN(auto mask, bytestring_p4rt_to_pi(mf.mask(), bitwidth));
        // makes sure that mask is not 0 (otherwise mf should be omitted)
        if (ternary_match_is_dont_care(mf)) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Invalid representation of 'don't care' ternary match, "
                                "omit match field instead of using 0 mask");
        }
        // makes sure that value == value & mask
        assert(value.size() == mask.size());
        for (size_t i = 0; i < value.size(); i++) {
            // parenthesis required because of C operator precedence
            if ((value[i] & mask[i]) != value[i]) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                    "Invalid ternary value, make sure value & mask == value");
            }
        }
        match_key->set_ternary(mf_id, value.data(), mask.data(), value.size());
        RETURN_OK_STATUS();
    }

    Status set_range_match(pi::MatchKey *match_key, pi_p4_id_t mf_id,
                           const p4v1::FieldMatch::Range &mf, size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto low, bytestring_p4rt_to_pi(mf.low(), bitwidth));
        ASSIGN_OR_RETURN(auto high, bytestring_p4rt_to_pi(mf.high(), bitwidth));
        assert(low.size() == high.size());
        if (range_match_is_dont_care(mf)) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Invalid representation of 'don't care' range match, "
                                "omit match field instead of using low=0 and high=2**bitwidth-1");
        }
        // makes sure that low <= high
        if (std::memcmp(low.data(), high.data(), low.size()) > 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Invalid range value, make sure low <= high");
        }
        match_key->set_range(mf_id, low.data(), high.data(), low.size());
        RETURN_OK_STATUS();
    }

    Status set_optional_match(pi::MatchKey *match_key, pi_p4_id_t mf_id,
                              const p4v1::FieldMatch::Optional &mf, size_t bitwidth) const {
        ASSIGN_OR_RETURN(auto value, bytestring_p4rt_to_pi(mf.value(), bitwidth));
        match_key->set_optional(mf_id, value.data(), value.size(), false /* is_wildcard */);
        RETURN_OK_STATUS();
    }

    Status construct_match_key(const p4v1::TableEntry &entry, pi::MatchKey *match_key) const {
        if (entry.is_default_action()) {
            if (!entry.match().empty()) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Non-empty key for default entry");
            }
            if (entry.priority() != 0) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Non-zero priority for default entry");
            }
            match_key->set_is_default(true);
            RETURN_OK_STATUS();
        }
        auto t_id = entry.table_id();
        bool need_priority = false;
        size_t num_match_fields;
        auto expected_mf_ids =
            pi_p4info_table_get_match_fields(p4info.get(), t_id, &num_match_fields);
        if (static_cast<size_t>(entry.match().size()) > num_match_fields) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Too many fields in match key");
        }

        int num_mf_matched = 0;  // check if some extra fields in the match key
        // the double loop is potentially too slow; refactor this code if it proves
        // to be a bottleneck
        for (size_t i = 0; i < num_match_fields; i++) {
            auto mf_id = expected_mf_ids[i];
            auto mf_info = pi_p4info_table_match_field_info(p4info.get(), t_id, i);
            need_priority = need_priority ||
                            (mf_info->match_type == PI_P4INFO_MATCH_TYPE_TERNARY) ||
                            (mf_info->match_type == PI_P4INFO_MATCH_TYPE_RANGE) ||
                            (mf_info->match_type == PI_P4INFO_MATCH_TYPE_OPTIONAL);
            auto mf = find_mf(entry, mf_id);

            if (mf != nullptr) {
                num_mf_matched++;
                auto bitwidth = mf_info->bitwidth;
                switch (mf_info->match_type) {
                    // For backward-compatibility with old workflow. A P4_14 valid match
                    // type is replaced by an exact match in the P4Info, which is why we
                    // read the value from the exact field in the P4Runtime message
                    // ('\x00' means invalid and every other value means valid).
                    case PI_P4INFO_MATCH_TYPE_VALID:
                        if (!mf->has_exact())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(set_valid_match(match_key, mf_id, mf->exact(), bitwidth));
                        break;
                    case PI_P4INFO_MATCH_TYPE_EXACT:
                        if (!mf->has_exact())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(set_exact_match(match_key, mf_id, mf->exact(), bitwidth));
                        break;
                    case PI_P4INFO_MATCH_TYPE_LPM:
                        if (!mf->has_lpm())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(set_lpm_match(match_key, mf_id, mf->lpm(), bitwidth));
                        break;
                    case PI_P4INFO_MATCH_TYPE_TERNARY:
                        if (!mf->has_ternary())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(
                            set_ternary_match(match_key, mf_id, mf->ternary(), bitwidth));
                        break;
                    case PI_P4INFO_MATCH_TYPE_RANGE:
                        if (!mf->has_range())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(set_range_match(match_key, mf_id, mf->range(), bitwidth));
                        break;
                    case PI_P4INFO_MATCH_TYPE_OPTIONAL:
                        if (!mf->has_optional())
                            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid match type");
                        RETURN_IF_ERROR(
                            set_optional_match(match_key, mf_id, mf->optional(), bitwidth));
                        break;
                    default:
                        assert(0);
                        break;
                }
            } else {  // missing field
                auto bitwidth = mf_info->bitwidth;
                auto nbytes = (bitwidth + 7) / 8;
                switch (mf_info->match_type) {
                    case PI_P4INFO_MATCH_TYPE_LPM:
                    case PI_P4INFO_MATCH_TYPE_TERNARY:
                    case PI_P4INFO_MATCH_TYPE_OPTIONAL:
                        // nothing to do: key, mask, pLen default to 0
                        break;
                    case PI_P4INFO_MATCH_TYPE_RANGE:
                        match_key->set_range(mf_id, common::range_default_lo(bitwidth).data(),
                                             common::range_default_hi(bitwidth).data(), nbytes);
                        break;
                    default:
                        RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                            "Missing non-ternary field in match key");
                }
            }
        }
        if (num_mf_matched != entry.match().size())
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Unknown field in match key");
        if (!need_priority && entry.priority() > 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Non-zero priority for non-ternary match");
        } else if (need_priority && entry.priority() == 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Zero priority for ternary match");
        } else if (need_priority) {
            match_key->set_priority(entry.priority());
        }
        RETURN_OK_STATUS();
    }

    // Called in table_insert & table_modify
    Status validate_action(const p4v1::TableEntry &entry) const {
        const auto table_id = entry.table_id();
        const auto &table_action = entry.action();
        auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
        auto table_is_indirect = (action_prof_id != PI_INVALID_ID);
        if (table_is_indirect && entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Cannot set / reset default action for indirect table {}",
                                table_id);
        }
        if (entry.is_default_action() &&
            pi_p4info_table_has_const_default_action(p4info.get(), table_id)) {
            RETURN_ERROR_STATUS(Code::PERMISSION_DENIED,
                                "Cannot set / reset default action for table {} which has a const "
                                "default action",
                                table_id);
        }
        if (!entry.has_action()) RETURN_OK_STATUS();
        if (table_is_indirect && table_action.type_case() == p4v1::TableAction::kAction) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Cannot provide direct action for indirect table {}", table_id);
        }
        if (!table_is_indirect && table_action.type_case() != p4v1::TableAction::kAction) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "Cannot provide indirect action for direct table {}", table_id);
        }
        // The PSA spec & the P4Runtime spec specify that tables with an action
        // profile implementation cannot define a default action, which means that
        // the rest of the checks are meaningless for indirect tables.
        if (table_is_indirect) RETURN_OK_STATUS();
        auto action_id = table_action.action().action_id();
        if (!check_p4_id(action_id, P4Ids::ACTION)) return make_invalid_p4_id_status();
        auto action_info = pi_p4info_table_get_action_info(p4info.get(), table_id, action_id);
        if (!action_info) RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid action for table");
        // most common case
        if (action_info->scope == PI_P4INFO_ACTION_SCOPE_TABLE_AND_DEFAULT) RETURN_OK_STATUS();
        if (action_info->scope == PI_P4INFO_ACTION_SCOPE_TABLE_ONLY && entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::PERMISSION_DENIED,
                                "Cannot use TABLE_ONLY action as default action");
        }
        if (action_info->scope == PI_P4INFO_ACTION_SCOPE_DEFAULT_ONLY &&
            !entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::PERMISSION_DENIED,
                                "Cannot use DEFAULT_ONLY action in table entry");
        }
        RETURN_OK_STATUS();
    }

    Status construct_action_data(uint32_t table_id, const p4v1::Action &action,
                                 pi::ActionEntry *action_entry) const {
        (void)table_id;
        action_entry->init_action_data(p4info.get(), action.action_id());
        auto action_data = action_entry->mutable_action_data();
        return ::pi::fe::proto::construct_action_data(p4info.get(), action, action_data);
    }

    Status construct_action_entry_indirect(uint32_t table_id, const p4v1::TableAction &table_action,
                                           pi::ActionEntry *action_entry) {
        auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
        // validate_action checked that table was indirect
        assert(action_prof_id != PI_INVALID_ID);
        auto action_prof_mgr = get_action_prof_mgr(action_prof_id);
        // cannot assert because the action prof id is provided by the PI
        assert(action_prof_mgr);
        ASSIGN_OR_RETURN(auto access_manual, action_prof_mgr->manual());
        pi_indirect_handle_t indirect_h;
        bool found_h;
        switch (table_action.type_case()) {
            case p4v1::TableAction::kActionProfileMemberId:
                found_h = access_manual->retrieve_member_handle(
                    table_action.action_profile_member_id(), &indirect_h);
                break;
            case p4v1::TableAction::kActionProfileGroupId:
                found_h = access_manual->retrieve_group_handle(
                    table_action.action_profile_group_id(), &indirect_h);
                break;
            default:
                assert(0);
        }
        // invalid member/group id
        if (!found_h) RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid member / group id");
        action_entry->init_indirect_handle(indirect_h);
        RETURN_OK_STATUS();
    }

    // the table_id is needed for indirect entries
    Status construct_action_entry(uint32_t table_id, const p4v1::TableAction &table_action,
                                  pi::ActionEntry *action_entry) {
        switch (table_action.type_case()) {
            case p4v1::TableAction::kAction:
                return construct_action_data(table_id, table_action.action(), action_entry);
            case p4v1::TableAction::kActionProfileMemberId:
            case p4v1::TableAction::kActionProfileGroupId:
                return construct_action_entry_indirect(table_id, table_action, action_entry);
            case p4v1::TableAction::kActionProfileActionSet:
                // This case is handled differently because in the one-shot case,
                // constructing the action entry actually requires creating / deleting
                // groups. construct_action_entry_oneshot is called instead.
                RETURN_ERROR_STATUS(Code::INTERNAL, "Unexpected call to construct_action_entry");
            default:
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Invalid table action type");
        }
    }

    Status construct_action_entry_oneshot(uint32_t table_id,
                                          const p4v1::ActionProfileActionSet &action_set,
                                          pi::ActionEntry *action_entry, SessionTemp *session) {
        auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
        // validate_action checked that table was indirect
        assert(action_prof_id != PI_INVALID_ID);
        auto action_prof_mgr = get_action_prof_mgr(action_prof_id);
        // cannot assert because the action prof id is provided by the PI
        assert(action_prof_mgr);
        ASSIGN_OR_RETURN(auto access_oneshot, action_prof_mgr->oneshot());

        pi_indirect_handle_t group_h;
        RETURN_IF_ERROR(access_oneshot->group_create(action_set, &group_h, session));
        action_entry->init_indirect_handle(group_h);
        session->cleanup_task_push(
            std::unique_ptr<OneShotCleanup>(new OneShotCleanup(access_oneshot, group_h)));
        RETURN_OK_STATUS();
    }

    // takes storage for meter_spec and counter_data to enable using stack storage
    Status construct_direct_resources(const p4v1::TableEntry &table_entry,
                                      pi::ActionEntry *action_entry, pi_meter_spec_t *meter_spec,
                                      pi_counter_data_t *counter_data) {
        if (table_entry.has_meter_config()) {
            p4_id_t meter_id =
                pi_get_table_direct_resource_p4_id(table_entry.table_id(), P4Ids::DIRECT_METER);
            if (meter_id == PI_INVALID_ID) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct meters");
            }
            RETURN_IF_ERROR(validate_meter_spec(table_entry.meter_config()));
            if (table_entry.has_meter_config()) {
                *meter_spec = meter_spec_proto_to_pi(table_entry.meter_config(), meter_id);
            } else {
                *meter_spec = meter_spec_default(meter_id);
            }
            action_entry->add_direct_res_config(meter_id, meter_spec);
        }

        if (table_entry.has_counter_data()) {
            p4_id_t counter_id =
                pi_get_table_direct_resource_p4_id(table_entry.table_id(), P4Ids::DIRECT_COUNTER);
            if (counter_id == PI_INVALID_ID) {
                RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Table has no direct counters");
            }
            *counter_data = counter_data_proto_to_pi(table_entry.counter_data(), counter_id);
            action_entry->add_direct_res_config(counter_id, counter_data);
        }

        RETURN_OK_STATUS();
    }

    // returns true if table supports idle timeout.
    // returns an error if idle_timeout_ns is not valid.
    StatusOr<bool> validate_entry_ttl(const p4v1::TableEntry &table_entry) {
        if (table_entry.idle_timeout_ns() < 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "idle_timeout_ns must be a positive value");
        }
        bool supports_idle_timeout =
            pi_p4info_table_supports_idle_timeout(p4info.get(), table_entry.table_id());
        if (table_entry.idle_timeout_ns() > 0 && !supports_idle_timeout) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "idle_timeout_ns must be set to 0 for tables which do not support "
                                "idle timeout");
        }
        return supports_idle_timeout;
    }

    // call this only if validate_entry_ttl succeeds and returns true.
    // we only set the ttl in the PI table entry if it's an INSERT of if it's a
    // MODIFY and the new value is different from the old one.
    void set_entry_ttl(const p4v1::TableEntry &table_entry, pi::ActionEntry *action_entry,
                       int64_t *previous_ttl /* nullptr for INSERT */) {
        if (previous_ttl == nullptr || (*previous_ttl != table_entry.idle_timeout_ns())) {
            action_entry->set_ttl(static_cast<uint64_t>(table_entry.idle_timeout_ns()));
        }
    }

    Status table_insert(const p4v1::TableEntry &table_entry, SessionTemp *session) {
        const auto table_id = table_entry.table_id();
        if (table_entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Cannot use INSERT for default entry");
        }

        if (!table_entry.has_action())
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "'action' field must be set");

        pi::MatchKey match_key(p4info.get(), table_id);
        RETURN_IF_ERROR(construct_match_key(table_entry, &match_key));

        RETURN_IF_ERROR(validate_action(table_entry));

        pi::ActionEntry action_entry;
        pi_meter_spec_t _meter_spec_storage;
        pi_counter_data_t _counter_data_storage;
        if (table_entry.action().type_case() == p4v1::TableAction::kActionProfileActionSet) {
            session->cleanup_scope_push();
            RETURN_IF_ERROR(construct_action_entry_oneshot(
                table_id, table_entry.action().action_profile_action_set(), &action_entry,
                session));
        } else {
            RETURN_IF_ERROR(construct_action_entry(table_id, table_entry.action(), &action_entry));
        }
        RETURN_IF_ERROR(construct_direct_resources(table_entry, &action_entry, &_meter_spec_storage,
                                                   &_counter_data_storage));

        ASSIGN_OR_RETURN(bool supports_idle_timeout, validate_entry_ttl(table_entry));
        if (supports_idle_timeout) set_entry_ttl(table_entry, &action_entry, nullptr);

        if (table_info_store.get_entry(table_id, match_key) != nullptr) {
            RETURN_ERROR_STATUS(Code::ALREADY_EXISTS,
                                "Match entry exists, use MODIFY if you wish to change action");
        }

        pi::MatchTable mt(session->get(), device_tgt, p4info.get(), table_id);
        pi_entry_handle_t handle;
        auto pi_status = mt.entry_add(match_key, action_entry, false, &handle);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when adding match entry to target");
        }

        if (table_entry.action().type_case() == p4v1::TableAction::kActionProfileActionSet) {
            table_info_store.add_entry(
                table_id, match_key,
                TableInfoStore::Data(handle, table_entry.controller_metadata(),
                                     table_entry.metadata(), table_entry.idle_timeout_ns(),
                                     action_entry.indirect_handle()));
            session->cleanup_scope_pop();
        } else {
            table_info_store.add_entry(
                table_id, match_key,
                TableInfoStore::Data(handle, table_entry.controller_metadata(),
                                     table_entry.metadata(), table_entry.idle_timeout_ns()));
        }

        if (supports_idle_timeout)
            RETURN_IF_ERROR(idle_timeout_buffer.insert_entry(match_key, table_entry));

        RETURN_OK_STATUS();
    }

    Status table_modify(const p4v1::TableEntry &table_entry, SessionTemp *session) {
        const auto table_id = table_entry.table_id();
        pi::MatchKey match_key(p4info.get(), table_id);
        RETURN_IF_ERROR(construct_match_key(table_entry, &match_key));

        RETURN_IF_ERROR(validate_action(table_entry));

        pi::ActionEntry action_entry;
        pi_meter_spec_t _meter_spec_storage;
        pi_counter_data_t _counter_data_storage;
        if (table_entry.has_action()) {
            if (table_entry.action().type_case() == p4v1::TableAction::kActionProfileActionSet) {
                session->cleanup_scope_push();
                RETURN_IF_ERROR(construct_action_entry_oneshot(
                    table_id, table_entry.action().action_profile_action_set(), &action_entry,
                    session));
            } else {
                RETURN_IF_ERROR(
                    construct_action_entry(table_id, table_entry.action(), &action_entry));
            }
        } else if (!table_entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "'action' field must be set for non-default entries");
        }
        RETURN_IF_ERROR(construct_direct_resources(table_entry, &action_entry, &_meter_spec_storage,
                                                   &_counter_data_storage));

        ASSIGN_OR_RETURN(bool supports_idle_timeout, validate_entry_ttl(table_entry));

        // we need this pointer to update the controller metadata and the one-shot
        // group handle (if needed) if the modify operation is successful
        auto entry_data = table_info_store.get_entry(table_id, match_key);

        if (entry_data == nullptr) RETURN_ERROR_STATUS(Code::NOT_FOUND, "Cannot find match entry");

        if (supports_idle_timeout) set_entry_ttl(table_entry, &action_entry, nullptr);

        pi::MatchTable mt(session->get(), device_tgt, p4info.get(), table_id);
        pi_status_t pi_status;
        if (table_entry.is_default_action()) {
            if (table_entry.has_action())
                pi_status = mt.default_entry_set(action_entry);
            else
                pi_status = mt.default_entry_reset();
        } else {
            pi_status = mt.entry_modify_wkey(match_key, action_entry);
        }
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when modifying match entry in target");
        }

        if (!table_entry.has_action()) {
            // cannot be false as the function returns early with an error otherwise
            assert(table_entry.is_default_action());
            entry_data->controller_metadata = 0;
            entry_data->metadata = "";
            entry_data->idle_timeout_ns = 0;
        } else {
            entry_data->controller_metadata = table_entry.controller_metadata();
            entry_data->metadata = table_entry.metadata();
            entry_data->idle_timeout_ns = table_entry.idle_timeout_ns();
            if (table_entry.action().type_case() == p4v1::TableAction::kActionProfileActionSet) {
                assert(entry_data->is_oneshot);
                auto *task = session->cleanup_task_back();
                // match entry add was successful: we need to cancel the new group
                // deletion and schedule the deletion of the old group instead
                dynamic_cast<OneShotCleanup *>(task)->update_group_h(
                    entry_data->oneshot_group_handle);
                entry_data->oneshot_group_handle = action_entry.indirect_handle();
            }
        }

        if (supports_idle_timeout)
            RETURN_IF_ERROR(idle_timeout_buffer.modify_entry(match_key, table_entry));

        RETURN_OK_STATUS();
    }

    Status table_delete(const p4v1::TableEntry &table_entry, SessionTemp *session) {
        const auto table_id = table_entry.table_id();
        if (table_entry.is_default_action()) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Cannot use DELETE for default entry");
        }

        pi::MatchKey match_key(p4info.get(), table_id);
        RETURN_IF_ERROR(construct_match_key(table_entry, &match_key));

        // we need this pointer to access the one-shot group handle (if needed for
        // this entry).
        auto entry_data = table_info_store.get_entry(table_id, match_key);
        if (entry_data == nullptr) RETURN_ERROR_STATUS(Code::NOT_FOUND, "Cannot find match entry");

        pi::MatchTable mt(session->get(), device_tgt, p4info.get(), table_id);
        auto pi_status = mt.entry_delete_wkey(match_key);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when deleting match entry in target");
        }

        if (entry_data->is_oneshot) {
            auto action_prof_id = pi_p4info_table_get_implementation(p4info.get(), table_id);
            auto action_prof_mgr = get_action_prof_mgr(action_prof_id);
            assert(action_prof_mgr);
            auto access_oneshot = action_prof_mgr->oneshot().ValueOrDie();
            session->cleanup_scope_push();
            session->cleanup_task_push(std::unique_ptr<OneShotCleanup>(
                new OneShotCleanup(access_oneshot, entry_data->oneshot_group_handle)));
        }

        table_info_store.remove_entry(table_id, match_key);

        if (pi_p4info_table_supports_idle_timeout(p4info.get(), table_id))
            RETURN_IF_ERROR(idle_timeout_buffer.delete_entry(match_key));

        RETURN_OK_STATUS();
    }

    ActionProfMgr *get_action_prof_mgr(uint32_t id) const {
        auto it = action_profs.find(id);
        return (it == action_profs.end()) ? nullptr : it->second.get();
    }

    void counter_data_pi_to_proto(const pi_counter_data_t &pi_data, p4v1::CounterData *data) const {
        if (pi_data.valid & PI_COUNTER_UNIT_PACKETS) data->set_packet_count(pi_data.packets);
        if (pi_data.valid & PI_COUNTER_UNIT_BYTES) data->set_byte_count(pi_data.bytes);
    }

    pi_counter_data_t counter_data_proto_to_pi(const p4v1::CounterData &data,
                                               pi_p4_id_t counter_id) const {
        pi_counter_data_t pi_data;
        switch (pi_p4info_counter_get_unit(p4info.get(), counter_id)) {
            case PI_P4INFO_COUNTER_UNIT_BYTES:
                pi_data.valid = PI_COUNTER_UNIT_BYTES;
                pi_data.bytes = data.byte_count();
                break;
            case PI_P4INFO_COUNTER_UNIT_PACKETS:
                pi_data.valid = PI_COUNTER_UNIT_PACKETS;
                pi_data.packets = data.packet_count();
                break;
            case PI_P4INFO_COUNTER_UNIT_BOTH:
                pi_data.valid = PI_COUNTER_UNIT_BYTES | PI_COUNTER_UNIT_PACKETS;
                pi_data.bytes = data.byte_count();
                pi_data.packets = data.packet_count();
                break;
        }
        return pi_data;
    }

    static Status validate_meter_spec(const p4v1::MeterConfig &config) {
        // The P4Runtime spec does not say anything about -1 being a valid value,
        // but to preserve backwards-compatibility with the old implementation, we
        // accept it. It means that the packet is always marked "green". The
        // standard P4Runtime way of achieving the same result is to keep the
        // appropriate MeterConfig field empty / unset.
        if (config.cir() < -1) RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Negative meter CIR");
        if (config.cburst() < -1)
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Negative meter CBurst");
        if (config.pir() < -1) RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Negative meter PIR");
        if (config.pburst() < -1)
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT, "Negative meter PBurst");
        auto max_burst = std::numeric_limits<uint32_t>::max();
        if (config.cburst() > static_cast<decltype(config.cburst())>(max_burst))
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED, "CBurst too large");
        if (config.pburst() > static_cast<decltype(config.pburst())>(max_burst))
            RETURN_ERROR_STATUS(Code::UNIMPLEMENTED, "Pburst too large");
        RETURN_OK_STATUS();
    }

    pi_meter_spec_t meter_spec_default(pi_p4_id_t meter_id) const {
        pi_meter_spec_t pi_meter_spec;
        pi_meter_spec.cir = static_cast<uint64_t>(-1);
        pi_meter_spec.cburst = static_cast<uint32_t>(-1);
        pi_meter_spec.pir = static_cast<uint64_t>(-1);
        pi_meter_spec.pburst = static_cast<uint32_t>(-1);
        pi_meter_spec.meter_unit =
            (pi_meter_unit_t)pi_p4info_meter_get_unit(p4info.get(), meter_id);
        pi_meter_spec.meter_type =
            (pi_meter_type_t)pi_p4info_meter_get_type(p4info.get(), meter_id);
        return pi_meter_spec;
    }

    bool meter_spec_is_default(const pi_meter_spec_t &pi_meter_spec) const {
        return pi_meter_spec.cir == static_cast<uint64_t>(-1) &&
               pi_meter_spec.cburst == static_cast<uint32_t>(-1) &&
               pi_meter_spec.pir == static_cast<uint64_t>(-1) &&
               pi_meter_spec.pburst == static_cast<uint32_t>(-1);
    }

    pi_meter_spec_t meter_spec_proto_to_pi(const p4v1::MeterConfig &config,
                                           pi_p4_id_t meter_id) const {
        pi_meter_spec_t pi_meter_spec;
        pi_meter_spec.cir = static_cast<uint64_t>(config.cir());
        pi_meter_spec.cburst = static_cast<uint32_t>(config.cburst());
        pi_meter_spec.pir = static_cast<uint64_t>(config.pir());
        pi_meter_spec.pburst = static_cast<uint32_t>(config.pburst());
        // pi_meter_spec.meter_unit = PI_METER_UNIT_DEFAULT;
        pi_meter_spec.meter_unit =
            (pi_meter_unit_t)pi_p4info_meter_get_unit(p4info.get(), meter_id);
        // pi_meter_spec.meter_type = PI_METER_TYPE_DEFAULT;
        pi_meter_spec.meter_type =
            (pi_meter_type_t)pi_p4info_meter_get_type(p4info.get(), meter_id);
        return pi_meter_spec;
    }

    void meter_spec_pi_to_proto(const pi_meter_spec_t &pi_meter_spec,
                                p4v1::MeterConfig *config) const {
        config->set_cir(pi_meter_spec.cir);
        if (pi_meter_spec.cburst == static_cast<decltype(pi_meter_spec.cburst)>(-1))
            config->set_cburst(-1);
        else
            config->set_cburst(pi_meter_spec.cburst);
        config->set_pir(pi_meter_spec.pir);
        if (pi_meter_spec.pburst == static_cast<decltype(pi_meter_spec.pburst)>(-1))
            config->set_pburst(-1);
        else
            config->set_pburst(pi_meter_spec.pburst);
    }

    Status counter_read_one_index(const SessionTemp &session, uint32_t counter_id,
                                  p4v1::CounterEntry *entry, bool hw_sync = false) const {
        // checked by caller
        assert(entry->has_index() && entry->index().index() >= 0);
        auto index = static_cast<size_t>(entry->index().index());
        int flags = hw_sync ? PI_COUNTER_FLAGS_HW_SYNC : PI_COUNTER_FLAGS_NONE;
        pi_counter_data_t counter_data;
        pi_status_t pi_status =
            pi_counter_read(session.get(), device_tgt, counter_id, index, flags, &counter_data);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading counter from target");
        }
        counter_data_pi_to_proto(counter_data, entry->mutable_data());
        RETURN_OK_STATUS();
    }

    Status meter_read_one_index(const SessionTemp &session, uint32_t meter_id,
                                p4v1::MeterEntry *entry) const {
        // checked by caller
        assert(entry->has_index() && entry->index().index() >= 0);
        auto index = static_cast<size_t>(entry->index().index());
        pi_meter_spec_t meter_spec;
        pi_status_t pi_status =
            pi_meter_read(session.get(), device_tgt, meter_id, index, &meter_spec);
        if (pi_status != PI_STATUS_SUCCESS) {
            RETURN_ERROR_STATUS(Code::UNKNOWN, "Error when reading meter spec from target");
        }
        if (!meter_spec_is_default(meter_spec)) {
            meter_spec_pi_to_proto(meter_spec, entry->mutable_config());
        }
        RETURN_OK_STATUS();
    }

    static Status validate_register_index(const p4v1::Index &index, size_t register_size) {
        if (index.index() < 0) {
            RETURN_ERROR_STATUS(Code::INVALID_ARGUMENT,
                                "A negative number is not a valid index value");
        }
        if (static_cast<uint64_t>(index.index()) >= register_size) {
            RETURN_ERROR_STATUS(Code::OUT_OF_RANGE, "Index exceeds the size of the register array");
        }
        RETURN_OK_STATUS();
    }

    // Returns UNIMPLEMENTED for registers whose type is not supported.
    StatusOr<const RegisterType *> get_register_type(pi_p4_id_t register_id) const {
        auto it = register_types.find(register_id);
        if (it == register_types.end()) return make_invalid_p4_id_status();
        if (!it->second.ok()) {
            const auto &status = it->second.status();
            RETURN_ERROR_STATUS(static_cast<Code>(status.code()), status.message());
        }
        return &it->second.ValueOrDie();
    }

    // Finds out how the cells of each register are represented in P4Runtime.
    static std::unordered_map<pi_p4_id_t, StatusOr<RegisterType>> make_register_types(
        const pi_p4info_t *p4info, const p4configv1::P4Info &p4info_proto) {
        std::unordered_map<pi_p4_id_t, StatusOr<RegisterType>> types;
        for (const auto &reg : p4info_proto.registers()) {
            auto register_id = reg.preamble().id();
            auto type = RegisterType::make(reg.type_spec(), p4info_proto.type_info());
            // the target uses the bitwidth stored in p4info, computed in
            // p4info_to_and_from_proto.cpp
            if (type.ok() && type.ValueOrDie().get_bitwidth() !=
                                 pi_p4info_register_get_bitwidth(p4info, register_id)) {
                type = RegisterType::unsupported("The bitwidth of the cells does not match p4info");
            }
            types.emplace(register_id, type);
        }
        return types;
    }

    static Status register_status_pi_to_proto(pi_status_t pi_status, const char *error_msg) {
        switch (pi_status) {
            case PI_STATUS_SUCCESS:
                RETURN_OK_STATUS();
            case PI_STATUS_NOT_IMPLEMENTED_BY_TARGET:
                RETURN_ERROR_STATUS(Code::UNIMPLEMENTED, error_msg);
            default:
                RETURN_ERROR_STATUS(Code::UNKNOWN, error_msg);
        }
    }

    Status register_write_one_index(const SessionTemp &session, uint32_t register_id, size_t index,
                                    const std::string &value) {
        auto pi_status =
            pi_register_write(session.get(), device_tgt, register_id, index, value.data());
        return register_status_pi_to_proto(pi_status, "Error when writing register to target");
    }

    // Reads a cell in the format of PI/pi_register.h.
    Status register_read_cell(const SessionTemp &session, pi_p4_id_t register_id,
                              const RegisterType &type, size_t index, std::string *value) const {
        value->assign((type.get_bitwidth() + 7) / 8, '\0');
        auto pi_status =
            pi_register_read(session.get(), device_tgt, register_id, index, &(*value)[0]);
        return register_status_pi_to_proto(pi_status, "Error when reading register from target");
    }

    Status register_read_one_index(const SessionTemp &session, const RegisterType &type,
                                   p4v1::RegisterEntry *entry) const {
        // checked by caller
        assert(entry->has_index() && entry->index().index() >= 0);
        auto index = static_cast<size_t>(entry->index().index());
        std::string value;
        RETURN_IF_ERROR(register_read_cell(session, entry->register_id(), type, index, &value));
        return type.pi_to_p4rt(value, entry->mutable_data());
    }

    // Adds to response the cells of a register which are not 0, for
    // save_forwarding_state.
    Status save_register_cells(const SessionTemp &session, pi_p4_id_t register_id,
                               const RegisterType &type, p4v1::ReadResponse *response) const {
        auto size = pi_p4info_register_get_size(p4info.get(), register_id);
        std::string value;
        for (size_t index = 0; index < size; index++) {
            RETURN_IF_ERROR(register_read_cell(session, register_id, type, index, &value));
            if (value.find_first_not_of('\0') == std::string::npos) continue;
            auto *entry = response->add_entities()->mutable_register_entry();
            entry->set_register_id(register_id);
            entry->mutable_index()->set_index(index);
            RETURN_IF_ERROR(type.pi_to_p4rt(value, entry->mutable_data()));
        }
        RETURN_OK_STATUS();
    }

    void idle_timeout_register_cb(StreamMessageResponseCb cb, void *cookie) {
        idle_timeout_buffer.stream_message_response_register_cb(cb, cookie);
        pi_table_idle_timeout_register_cb(device_id, &DeviceMgrImp::idle_timeout_cb,
                                          static_cast<void *>(this));
    }

    static void idle_timeout_cb(pi_dev_id_t dev_id, p4_id_t table_id,
                                const pi_match_key_t *match_key, pi_entry_handle_t handle,
                                void *cookie) {
        (void)handle;
        auto *device_mgr = static_cast<DeviceMgrImp *>(cookie);
        if (dev_id != device_mgr->device_id) {
            Logger::get()->error("Idle timeout notification does not match device");
            return;
        }
        pi::MatchKey mk(device_mgr->p4info.get(), table_id);
        mk.from(match_key);
        // move match key to avoid extra copies
        device_mgr->idle_timeout_buffer.handle_notification(table_id, std::move(mk));
    }

    // Saves the existing forwarding state as one ReadResponse message; meant to
    // be used for the RECONCILE_AND_COMMIT mode of SetForwardingPipeline.
    // We assume that the caller has acquired unique access from
    // access_arbitration, which is why we call the internal version of read.
    // The order of the read is important: to avoid dependency issues, we want to
    // make sure that when the state is replayed we populate action profiles
    // before match-action tables. This relies on our knowledge of the rest of the
    // implementation, since we know that the read operations will be done in
    // order.
    Status save_forwarding_state(p4v1::ReadResponse *response) {
        p4v1::ReadRequest request;
        // setting the device id is not really necessary since DeviceMgr::Read does
        // not check it (check is done by the server)
        request.set_device_id(device_id);
        {
            auto *entity = request.add_entities();
            entity->mutable_action_profile_member();
        }
        {
            auto *entity = request.add_entities();
            entity->mutable_action_profile_group();
        }
        {
            auto *entity = request.add_entities();
            entity->mutable_table_entry();
        }
        {
            auto *entity = request.add_entities();
            entity->mutable_meter_entry();
        }
        {
            auto *entity = request.add_entities();
            entity->mutable_counter_entry();
        }
        RETURN_IF_ERROR(read_(request, response));
        // Only the register cells which are not 0 are saved: the cells of the new
        // config start at 0, so the others do not need to be replayed, and the new
        // config can remove a register or make it smaller as long as the cells
        // which are lost are 0. Registers which cannot be read are skipped: those
        // whose type is not supported, and those of targets which do not support
        // registers (UNIMPLEMENTED). Their state cannot be preserved, but this
        // used to be the case for all registers.
        SessionTemp session(false /* = batch */);
        for (auto r_id = pi_p4info_register_begin(p4info.get());
             r_id != pi_p4info_register_end(p4info.get());
             r_id = pi_p4info_register_next(p4info.get(), r_id)) {
            auto it = register_types.find(r_id);
            if (it == register_types.end() || !it->second.ok()) continue;
            p4v1::ReadResponse register_response;
            auto status =
                save_register_cells(session, r_id, it->second.ValueOrDie(), &register_response);
            if (status.code() == Code::UNIMPLEMENTED) continue;
            RETURN_IF_ERROR(status);
            response->MergeFrom(register_response);
        }
        RETURN_OK_STATUS();
    }

    device_id_t device_id;
    // for now, we assume all possible pipes of device are programmed in the same
    // way
    pi_dev_tgt_t device_tgt;

    static p4::server::v1::Config default_server_config;
    ServerConfigAccessor server_config;

    StreamMessageResponseCb cb_{};
    void *cookie_{nullptr};

    bool is_p4_config_set{false};
    p4configv1::P4Info p4info_proto;
    bool has_config_cookie{false};
    p4v1::ForwardingPipelineConfig::Cookie config_cookie;
    ConfigFile saved_device_config;

    P4InfoWrapper p4info{nullptr, p4info_deleter};

    TableInfoStore table_info_store;

    PacketIOMgr packet_io;

    DigestMgr digest_mgr;

    // only includes the registers whose type is supported
    std::unordered_map<pi_p4_id_t, StatusOr<RegisterType>> register_types{};

    IdleTimeoutBuffer idle_timeout_buffer;

    std::unordered_map<pi_p4_id_t, std::unique_ptr<ActionProfMgr>> action_profs{};

    std::unique_ptr<PreMcMgr> pre_mc_mgr;
    std::unique_ptr<PreCloneMgr> pre_clone_mgr;

    mutable AccessArbitration access_arbitration;

    WatchPortEnforcer watch_port_enforcer;
};

/* static */
p4::server::v1::Config DeviceMgrImp::default_server_config;

DeviceMgr::DeviceMgr(device_id_t device_id) {
    pimp = std::unique_ptr<DeviceMgrImp>(new DeviceMgrImp(device_id));
}

DeviceMgr::~DeviceMgr() {}

// PIMPL forwarding

Status DeviceMgr::pipeline_config_set(p4v1::SetForwardingPipelineConfigRequest::Action action,
                                      const p4v1::ForwardingPipelineConfig &config) {
    return pimp->pipeline_config_set(action, config);
}

Status DeviceMgr::pipeline_config_get(
    p4v1::GetForwardingPipelineConfigRequest::ResponseType response_type,
    p4v1::ForwardingPipelineConfig *config) {
    return pimp->pipeline_config_get(response_type, config);
}

Status DeviceMgr::write(const p4v1::WriteRequest &request) { return pimp->write(request); }

Status DeviceMgr::read(const p4v1::ReadRequest &request, p4v1::ReadResponse *response) const {
    return pimp->read(request, response);
}

Status DeviceMgr::read_one(const p4v1::Entity &entity, p4v1::ReadResponse *response) const {
    return pimp->read_one(entity, response);
}

Status DeviceMgr::stream_message_request_handle(const p4v1::StreamMessageRequest &request) {
    return pimp->stream_message_request_handle(request);
}

void DeviceMgr::stream_message_response_register_cb(StreamMessageResponseCb cb, void *cookie) {
    return pimp->stream_message_response_register_cb(std::move(cb), cookie);
}

Status DeviceMgr::server_config_set(const p4::server::v1::Config &config) {
    return pimp->server_config_set(config);
}

Status DeviceMgr::server_config_get(p4::server::v1::Config *config) {
    return pimp->server_config_get(config);
}

void DeviceMgr::init(size_t max_devices) { DeviceMgrImp::init(max_devices); }

Status DeviceMgr::init() { return DeviceMgrImp::init(); }

Status DeviceMgr::init(const p4::server::v1::Config &config) { return DeviceMgrImp::init(config); }

Status DeviceMgr::init(const std::string &config_text, const std::string &version) {
    return DeviceMgrImp::init(config_text, version);
}

void DeviceMgr::destroy() { DeviceMgrImp::destroy(); }

}  // namespace proto

}  // namespace fe

}  // namespace pi
