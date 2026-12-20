#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ofquack {

//! Fusion's REST resources (GET /<family>/resources/latest/<resource>). Ported
//! from the JDBC driver (metadata/RestCatalog.kt, http/RestClient.kt,
//! core/RestReader.kt, RestChildReader.kt, RestFinders.kt).

//! An API family and the schema an attached catalog shows it as.
struct RestFamily {
	const char *schema;
	const char *path;
};
constexpr RestFamily REST_FAMILIES[] = {{"rest", "fscmRestApi"}, {"rest_hcm", "hcmRestApi"}, {"rest_crm", "crmRestApi"}};

struct RestAttribute {
	std::string name;
	std::string type; //!< as the describe spells it: string, integer, number, date, datetime, boolean, ...
	bool queryable = false;
	std::string title;

	//! Attachments and the like are listed, never read.
	bool Readable() const;
};

struct RestFinder {
	struct Parameter {
		std::string name;
		std::string type;
		bool required = false;
	};
	std::string name;
	std::string title;
	std::vector<Parameter> parameters;
};

//! A resource or a child resource, as its describe has it.
struct RestNode {
	std::string name;
	std::string title;
	std::vector<RestAttribute> attributes;
	//! The parameters of its PrimaryKey finder, when all are attributes it can
	//! return; empty otherwise. A child's is unique only within its parent.
	std::vector<std::string> key;
	std::vector<RestFinder> finders; //!< without PrimaryKey
	std::vector<RestNode> children;

	const RestAttribute *Attribute(const std::string &attribute) const;
};

using RestParams = std::vector<std::pair<std::string, std::string>>;

//! `path` with the parameters, percent-encoded (%20, not +), after its own query if it has one.
std::string RestUrl(const std::string &path, const RestParams &params);
std::string RestResourcePath(const std::string &family, const std::string &resource);

//! Names of a family's resources, from `describe?metadataMode=list`.
std::vector<std::string> ParseRestList(const std::string &body);
RestNode ParseRestDescribe(const std::string &name, const std::string &body);

struct RestField {
	std::string name;
	std::string type;
};

struct RestItem {
	std::vector<std::optional<std::string>> values; //!< in the order of the fields asked
	std::string self;                               //!< href of its self link, if it has links
	std::string child;                              //!< href of its link to the child asked, if any
	std::optional<std::string> nested;              //!< JSON of the expanded child collection
};

struct RestPage {
	std::vector<RestItem> items;
	bool has_more = false;
	int64_t total = -1; //!< totalResults, -1 when not given
};

//! One page of a collection, checked: an answer without items, one whose count
//! is not the items it holds, from another offset, empty yet saying more
//! follows, or with a value its type cannot hold exactly is an error, never
//! data nor the end of it.
RestPage ParseRestPage(const std::string &body, uint64_t offset, const std::vector<RestField> &fields,
                       const std::string &child = "");

//! An expanded child collection, or nothing when it is absent, cut or not
//! whole: its rows come in no fixed order, so it is then read again from the start.
std::optional<RestPage> WholeNestedPage(const std::optional<std::string> &nested, const std::vector<RestField> &fields);
//! The self link of an expanded child collection, or empty.
std::string NestedSelf(const std::optional<std::string> &nested);

//! The path and query of a link the API gave. One to another host or outside
//! the family is refused: the credentials go nowhere else.
std::string RestRelative(const std::string &href, const std::string &host, const std::string &family);

//! What an error body says: o:errorDetails, else detail or title, else its text.
std::string RestReason(const std::string &body);

//! A text constant a filter can carry, quoted; nothing for one whose meaning
//! there is not proven: '' matched every row, * is a wildcard, the escaping of
//! a quote is unknown.
std::optional<std::string> RestTextLiteral(const std::string &text);

//! Conditions on `attribute`, each one request, that together match the values
//! and the ranges and no row twice.
std::vector<std::string> RestKeyBatches(const std::string &attribute, const std::vector<std::string> &literals,
                                        const std::vector<std::pair<int64_t, int64_t>> &ranges = {});

//! The finder parameter, checked against the describe before anything is sent:
//! what Fusion does with an unknown, missing or empty value is not known, and
//! answering every row is among the possibilities.
std::string RestFinderCall(const RestNode &resource, const std::string &finder,
                           const std::vector<std::pair<std::string, std::string>> &values);

constexpr uint64_t REST_PAGE_ROWS = 500;
//! The limit of an expanded read holds for the parents and for each one's rows.
constexpr uint64_t REST_EXPAND_ROWS = 100;

//! Pages through one collection and decides when it has been read whole.
//!
//! By key when it can: rows after the last key seen, so nothing shifts under
//! the read. Otherwise by offset, which proves itself: no row may come twice,
//! and the rows must be as many as Fusion counts.
class RestPager {
public:
	RestPager() = default;
	//! `by_key`: ordered by `key`, one queryable integer, whose value is
	//! fields[key_positions[0]].
	RestPager(std::string label, const RestNode &node, std::string q, std::string finder,
	          std::vector<size_t> key_positions, bool top_level, uint64_t limit);

	//! The paging parameters of the next request (limit, offset, orderBy, q, finder).
	RestParams Next() const;
	uint64_t Offset() const {
		return by_key ? 0 : offset;
	}
	//! Whether a row is told apart by its key; by its self link otherwise.
	bool Keyed() const {
		return !key_positions.empty();
	}
	//! Takes a page in; throws when the read would repeat or miss rows.
	void Accept(const RestPage &page);
	bool Done() const {
		return done;
	}

private:
	std::string label;
	std::string q;
	std::string finder;
	std::string order_by;
	std::string key;
	std::vector<size_t> key_positions;
	bool by_key = false;
	uint64_t limit = REST_PAGE_ROWS;
	uint64_t offset = 0;
	uint64_t pages = 0;
	int64_t total = -1;
	std::optional<std::string> last;
	std::unordered_set<std::string> seen;
	bool done = false;
};

} // namespace ofquack
