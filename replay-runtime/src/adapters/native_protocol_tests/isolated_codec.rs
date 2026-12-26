//! A private codec reused by a single recording and two independent replay loads.
use super::*;
use traffic_policy_value::BindingRegistry;
use traffic_value::{
    Value as Logical,
    codec::{
        CodecDescriptor, CodecProvider, PreparedCodec, Recognition, ValueCodec, ValueDocument,
    },
};

const ID: &str = "fixture-private-document";

struct PrivateDocument(PreparedCodec);

impl CodecProvider for PrivateDocument {
    fn descriptor(&self) -> CodecDescriptor {
        CodecDescriptor { id: ID, version: 1 }
    }

    fn recognize(&self, _: &[u8], _: &Logical) -> Result<Recognition> {
        Ok(Recognition::Unrecognized)
    }

    fn prepare(&self, configuration: &Logical) -> Result<Arc<dyn ValueCodec>> {
        assert_eq!(configuration, &Logical::Null);
        Ok(Arc::new(Self(self.0.clone())))
    }
}

impl ValueCodec for PrivateDocument {
    fn decode(&self, bytes: &[u8]) -> Result<Arc<dyn ValueDocument>> {
        self.0.decode(bytes)
    }
}

pub(super) fn install(providers: &mut DependencyProviders) -> Codec {
    let mut codecs = providers.bindings().codecs().clone();
    let json = codecs.prepare("json", &Logical::Null).unwrap();
    codecs.register(Arc::new(PrivateDocument(json))).unwrap();
    *providers.bindings_mut() = BindingRegistry::new(codecs);
    Codec::registered(ID, Value::Null).unwrap()
}

#[tokio::test]
async fn instance_codec_reaches_request_and_response_for_eager_and_lazy_replay() {
    assert_round_trip(Capture::IsolatedCodec).await;
    assert!(
        crate::protocols::default_providers()
            .bindings()
            .codecs()
            .installation_identity(ID)
            .is_none()
    );
}
