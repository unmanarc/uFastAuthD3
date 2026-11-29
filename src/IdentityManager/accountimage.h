#pragma once

#include "ds_account.h"

/** @brief Bounded, authenticated account image validation. */
namespace AccountImage
{
/** @brief Default optional profile photo definition installed with the database. */
AccountDetailField defaultField();
/** @brief Validate image policy and prohibit image login identifiers and uniqueness. */
bool validDefinition(const AccountDetailField &field);
/** @brief Apply account policy and data URL validation, delegating binary inspection to Core::Memory::Images. */
bool validate(std::string_view value, const boost::json::value &attributes);
}
