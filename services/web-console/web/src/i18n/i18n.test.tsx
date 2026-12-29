import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { I18nProvider, LanguageSwitcher, useI18n } from "./index";
import { enUS } from "./locales/en-US";
import { zhCN } from "./locales/zh-CN";

function DemoText() {
  const { t } = useI18n();
  return (
    <div>
      <h1>{t("search.title")}</h1>
      <LanguageSwitcher />
    </div>
  );
}

describe("i18n Chinese and English switching", () => {
  it("switches live between zh-CN and en-US and syncs document lang", async () => {
    const user = userEvent.setup();
    render(
      <I18nProvider initialLocale="zh-CN">
        <DemoText />
      </I18nProvider>,
    );

    expect(screen.getByRole("heading", { name: "智能检索工作台" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("zh-CN");

    await user.click(screen.getByRole("button", { name: "EN" }));
    expect(screen.getByRole("heading", { name: "Search Workspace" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("en-US");

    await user.click(screen.getByRole("button", { name: "中文" }));
    expect(screen.getByRole("heading", { name: "智能检索工作台" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("zh-CN");
  });

  it("maintains 100% key parity between zh-CN and en-US locale dictionaries", () => {
    expect(Object.keys(zhCN).sort()).toEqual(Object.keys(enUS).sort());
  });
});
