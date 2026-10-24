#pragma once
#include "App.h"

namespace ds {
// Explicit template instantiation is exempt from member access checking. Keep
// this fixture's private member pointer here without changing the app's API or
// class definition; the pointer retains the production method's access mangling.
template<class Tag, typename Tag::type Member>
struct FixturePrivateMember {
    friend typename Tag::type fixtureMember(Tag) { return Member; }
};
struct ActiveDocumentMember {
    using type = DocumentContext& (AppContext::*)();
    friend type fixtureMember(ActiveDocumentMember);
};
template struct FixturePrivateMember<ActiveDocumentMember,
    static_cast<ActiveDocumentMember::type>(&AppContext::activeStaticDocument)>;
struct ProjectSaveMirrorMember {
    using type = void (AppContext::*)();
    friend type fixtureMember(ProjectSaveMirrorMember);
};
template struct FixturePrivateMember<ProjectSaveMirrorMember,
    &AppContext::resetProjectSaveMirrorFromActive>;
struct AppContextFixtureAccess {
    static DocumentContext& active(AppContext& ctx) {
        return (ctx.*fixtureMember(ActiveDocumentMember{}))();
    }
    static void synchronizeProjectSaveMirror(AppContext& ctx) {
        (ctx.*fixtureMember(ProjectSaveMirrorMember{}))();
    }
};
}

