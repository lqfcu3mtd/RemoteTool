#pragma once

// Deterministic, strict JSON serialization for the JsonValue tree.

#include <string>

#include "rmt/config/strict_json.h"

namespace rmt::config {

// Serialize value as compact JSON while preserving JsonObject insertion order.
// Returns an empty string if the tree contains a duplicate object key, a
// non-finite double, or a value that cannot be formatted. JSON documents are
// never empty, so callers can use an empty result as the failure signal. The
// result is assembled privately and is returned only after the whole tree has
// been validated and serialized; failures never expose partial JSON.
std::string write_json(const JsonValue& value);

}  // namespace rmt::config
