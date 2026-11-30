using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Deltanium.Blocker.Services.Utils;
using FluentAssertions;
using Xunit;

namespace deltanium_blocker.Tests.Services;

public class MonthlyContractValidationTests
{
    // What the Store hashes (System.Text.Json over a SortedDictionary), status still PendingAppApproval.
    private const string Canonical =
        "{\"appPublicKey\":\"02aa\",\"contractId\":\"c1\",\"contractType\":\"TimeFixed\",\"createdAtUnix\":99,\"endDateUnix\":2592100," +
        "\"fileIds\":[\"a\",\"b\"],\"startDateUnix\":100,\"status\":\"PendingAppApproval\",\"storageNodePublicKey\":\"03bb\"," +
        "\"totalFee\":\"0.0500000000\",\"totalFileSize\":2060}";

    private static string Hash(string s) => System.Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    // As it arrives on chain: marked Active, numbers as strings, fileIds in the Store's order.
    private static JsonElement Content(string fee = "0.0500000000") => JsonDocument.Parse(
        "{\"appPublicKey\":\"02aa\",\"contractId\":\"c1\",\"contractType\":\"TimeFixed\",\"createdAtUnix\":\"99\",\"endDateUnix\":\"2592100\"," +
        "\"fileIds\":[\"b\",\"a\"],\"startDateUnix\":\"100\",\"status\":\"Active\",\"storageNodePublicKey\":\"03bb\"," +
        $"\"totalFee\":\"{fee}\",\"totalFileSize\":\"2060\"}}").RootElement;

    [Fact]
    public void A_monthly_contract_hash_is_recomputed_from_its_content()
    {
        TransactionValidationService.IsMonthlyContract(Content()).Should().BeTrue();
        TransactionValidationService.ContentHashMatches(Content(), Hash(Canonical)).Should().BeTrue();
    }

    [Fact]
    public void A_fee_changed_after_signing_no_longer_matches()
    {
        TransactionValidationService.ContentHashMatches(Content("5.0000000000"), Hash(Canonical)).Should().BeFalse();
    }

    [Fact]
    public void Open_ended_and_yearly_contracts_are_not_monthly()
    {
        JsonDocument.Parse("{\"contractType\":\"OpenEnded\",\"startDateUnix\":100}").RootElement
            .Let(TransactionValidationService.IsMonthlyContract).Should().BeFalse();
        JsonDocument.Parse("{\"contractType\":\"TimeFixed\",\"startDateUnix\":100,\"endDateUnix\":31536100}").RootElement
            .Let(TransactionValidationService.IsMonthlyContract).Should().BeFalse();
    }
}

internal static class LetExt
{
    public static T Let<TIn, T>(this TIn x, System.Func<TIn, T> f) => f(x);
}
